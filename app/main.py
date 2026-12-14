import hmac
from contextlib import asynccontextmanager
from typing import Literal
from urllib.parse import urlsplit

import psycopg
from fastapi import Depends, FastAPI, Header, HTTPException, Request
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from fastapi.responses import FileResponse, JSONResponse, PlainTextResponse
from langchain_core.messages import HumanMessage
from langchain_ollama import ChatOllama
from langgraph.checkpoint.postgres.aio import AsyncPostgresSaver
from langgraph.types import Command
from pydantic import BaseModel, Field

from zt_guard import (
    ACL,
    AuthError,
    GuardConfig,
    GuardPipeline,
    IdentityProviderUnavailable,
    JwtVerifier,
    PolicyEnforcer,
    Principal,
    RateLimiter,
    TokenBudget,
    jwks_resolver,
    metrics,
    security_event,
)
from zt_guard.approvals import InMemoryApprovalQueue, PostgresApprovalQueue, notify_approvers

from .config import STATIC_DIR, production_problems, settings
from .demo import PAGES
from .graph.builder import build_graph
from .graph.nodes import Nodes
from .telemetry import setup_logging, setup_tracing
from .tools.registry import TOOLS

acl = ACL(settings.policy_file, settings.dev_api_keys)
verifier = JwtVerifier(
    issuer=settings.jwt_issuer,
    audience=settings.jwt_audience,
    roles_claim=settings.jwt_roles_claim,
    known_roles=set(acl.roles),
    resolve_key=jwks_resolver(settings.jwt_jwks_url),
)
bearer = HTTPBearer(auto_error=False)
CHALLENGE = {"WWW-Authenticate": "Bearer"}
INTERNAL_PATHS = ("/healthz", "/metrics")
limiter = RateLimiter(settings.rate_limit_per_minute)
budget = TokenBudget(settings.daily_token_budget)


@asynccontextmanager
async def lifespan(app: FastAPI):
    problems = production_problems(settings) if settings.environment == "production" else []
    if problems:
        raise RuntimeError("refusing to start in production: " + "; ".join(problems))
    setup_logging()
    setup_tracing()
    guard = GuardPipeline(GuardConfig(
        enable_llama_guard=settings.enable_llama_guard,
        enable_prompt_guard=settings.enable_prompt_guard,
        ollama_url=settings.ollama_url,
        guard_model=settings.guard_model,
        prompt_guard_model=settings.prompt_guard_model,
    ))
    llm = ChatOllama(model=settings.agent_model, base_url=settings.ollama_url, temperature=0)
    async with AsyncPostgresSaver.from_conn_string(settings.database_url) as saver:
        await saver.setup()
        async with await psycopg.AsyncConnection.connect(settings.database_url, autocommit=True) as conn:
            queue = PostgresApprovalQueue(conn)
            await queue.setup()
            app.state.approvals = queue
            app.state.graph = build_graph(Nodes(llm, guard, PolicyEnforcer(acl, TOOLS), budget), saver)
            yield
    await guard.close()


app = FastAPI(title="Zero-Trust Agent Gateway", lifespan=lifespan)
app.state.approvals = InMemoryApprovalQueue()


@app.middleware("http")
async def transport_security(request: Request, call_next):
    secure = request.url.scheme == "https"
    if settings.require_https and not secure and not request.url.path.startswith(INTERNAL_PATHS):
        return JSONResponse({"detail": "https required"}, status_code=403)
    response = await call_next(request)
    response.headers.setdefault("Cache-Control", "no-store")
    response.headers.setdefault("X-Content-Type-Options", "nosniff")
    if secure:
        response.headers.setdefault("Strict-Transport-Security", "max-age=31536000; includeSubDomains")
    return response


class ChatRequest(BaseModel):
    message: str = Field(min_length=1, max_length=8000)
    context: list[str] = Field(default_factory=list, max_length=10)


class ApprovalRequest(BaseModel):
    decisions: dict[str, Literal["approve", "reject"]]


def api_key_principal(x_api_key: str | None) -> Principal:
    role = acl.principal(x_api_key) if x_api_key else None
    if role is None:
        raise HTTPException(401, "invalid API key")
    return Principal(subject=f"api-key:{role}", role=role)


def principal(
    credentials: HTTPAuthorizationCredentials | None = Depends(bearer),
    x_api_key: str | None = Header(default=None),
) -> Principal:
    who = authenticate(credentials, x_api_key)
    retry_after = limiter.check(who.subject)
    if retry_after:
        security_event("rate_limited", subject=who.subject)
        raise HTTPException(429, "rate limit exceeded", headers={"Retry-After": str(retry_after)})
    return who


def authenticate(credentials: HTTPAuthorizationCredentials | None, x_api_key: str | None) -> Principal:
    if settings.auth_mode == "api_key":
        return api_key_principal(x_api_key)
    if credentials is None:
        raise HTTPException(401, "missing bearer token", headers=CHALLENGE)
    try:
        return verifier.verify(credentials.credentials)
    except IdentityProviderUnavailable as exc:
        security_event("auth_unavailable", reason=str(exc))
        raise HTTPException(503, "identity provider unavailable") from exc
    except AuthError as exc:
        security_event("auth_failed", reason=str(exc))
        raise HTTPException(401, "invalid token", headers=CHALLENGE) from exc


def thread(session_id: str) -> dict:
    return {"configurable": {"thread_id": session_id}, "recursion_limit": 25}


async def snapshot(session_id: str):
    return await app.state.graph.aget_state(thread(session_id))


async def respond(session_id: str) -> dict:
    snap = await snapshot(session_id)
    approvals = [i.value for task in snap.tasks for i in task.interrupts]
    if approvals:
        is_new = await app.state.approvals.add(session_id, snap.values.get("owner", ""), approvals[0])
        if is_new:
            await notify_approvers(settings.approval_webhook_url, session_id, approvals[0])
        return {"session_id": session_id, "status": "awaiting_approval", "approvals": approvals}
    await app.state.approvals.remove(session_id)
    status = "blocked" if snap.values.get("blocked") else "completed"
    return {"session_id": session_id, "status": status, "reply": snap.values["messages"][-1].content}


@app.post("/v1/sessions/{session_id}/messages")
async def send_message(session_id: str, body: ChatRequest, who: Principal = Depends(principal)):
    snap = await snapshot(session_id)
    if snap.values and snap.values.get("owner") != who.subject:
        raise HTTPException(403, "session belongs to another principal")
    if snap.next:
        raise HTTPException(409, "session is awaiting approval")
    if budget.exhausted(who.subject):
        security_event("budget_exhausted", subject=who.subject)
        raise HTTPException(429, "daily token budget exhausted",
                            headers={"Retry-After": str(budget.seconds_until_reset())})
    inputs = {"messages": [HumanMessage(content=body.message)], "role": who.role,
              "owner": who.subject, "context": body.context}
    await app.state.graph.ainvoke(inputs, thread(session_id))
    return await respond(session_id)


@app.post("/v1/sessions/{session_id}/approvals")
async def resolve_approval(session_id: str, body: ApprovalRequest, who: Principal = Depends(principal)):
    if who.role != "approver":
        raise HTTPException(403, "only approvers can resolve approvals")
    snap = await snapshot(session_id)
    if not snap.next:
        raise HTTPException(409, "nothing to approve")
    if snap.values.get("owner") == who.subject:
        raise HTTPException(403, "you cannot approve your own request")
    security_event("approval_submitted", session_id=session_id, approver=who.subject,
                   decisions=body.decisions)
    await app.state.graph.ainvoke(Command(resume=body.decisions), thread(session_id))
    return await respond(session_id)


@app.get("/v1/approvals/pending")
async def pending_approvals(who: Principal = Depends(principal)):
    if who.role != "approver":
        raise HTTPException(403, "only approvers can list approvals")
    return [item.as_dict() for item in await app.state.approvals.pending()]


@app.get("/v1/sessions/{session_id}")
async def get_session(session_id: str, who: Principal = Depends(principal)):
    snap = await snapshot(session_id)
    if not snap.values:
        raise HTTPException(404, "unknown session")
    if who.subject != snap.values.get("owner") and who.role != "approver":
        raise HTTPException(403, "forbidden")
    return await respond(session_id)


@app.get("/healthz")
def healthz() -> dict:
    return {"status": "ok"}


def metrics_access(credentials: HTTPAuthorizationCredentials | None = Depends(bearer)) -> None:
    expected = settings.metrics_token
    if not expected:
        return
    supplied = credentials.credentials if credentials else ""
    if not hmac.compare_digest(supplied.encode(), expected.encode()):
        raise HTTPException(401, "metrics token required", headers=CHALLENGE)


@app.get("/metrics", dependencies=[Depends(metrics_access)])
def get_metrics() -> dict:
    return metrics.snapshot()


@app.get("/metrics/prometheus", response_class=PlainTextResponse, dependencies=[Depends(metrics_access)])
def get_prometheus_metrics() -> str:
    return metrics.prometheus()


@app.get("/approver/config.json")
def approver_config() -> dict:
    return {"issuer": settings.jwt_issuer, "client_id": settings.approver_client_id}


@app.get("/approver")
def approver_page() -> FileResponse:
    return approver_asset("approver.html", "text/html")


@app.get("/approver/app.js")
def approver_script() -> FileResponse:
    return approver_asset("approver.js", "text/javascript")


@app.get("/approver/app.css")
def approver_styles() -> FileResponse:
    return approver_asset("approver.css", "text/css")


def approver_asset(name: str, media_type: str) -> FileResponse:
    idp = urlsplit(settings.jwt_issuer)
    policy = (f"default-src 'none'; script-src 'self'; style-src 'self'; "
              f"connect-src 'self' {idp.scheme}://{idp.netloc}; "
              "base-uri 'none'; form-action 'none'; frame-ancestors 'none'")
    return FileResponse(STATIC_DIR / name, media_type=media_type,
                        headers={"Content-Security-Policy": policy})


@app.get("/demo/pages/{name}", response_class=PlainTextResponse)
def demo_page(name: str) -> str:
    if name not in PAGES:
        raise HTTPException(404)
    return PAGES[name]
