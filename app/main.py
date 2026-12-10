from contextlib import asynccontextmanager
from typing import Literal

from fastapi import Depends, FastAPI, Header, HTTPException
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from fastapi.responses import PlainTextResponse
from langchain_core.messages import HumanMessage
from langchain_ollama import ChatOllama
from langgraph.checkpoint.postgres.aio import AsyncPostgresSaver
from langgraph.types import Command
from pydantic import BaseModel, Field

from .auth import AuthError, IdentityProviderUnavailable, JwtVerifier, Principal, jwks_resolver
from .config import settings
from .demo import PAGES
from .graph.builder import build_graph
from .graph.nodes import Nodes
from .guard.pipeline import GuardPipeline
from .metrics import metrics
from .policy.acl import ACL
from .policy.enforcer import PolicyEnforcer
from .telemetry import security_event, setup_logging, setup_tracing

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


@asynccontextmanager
async def lifespan(app: FastAPI):
    setup_logging()
    setup_tracing()
    guard = GuardPipeline()
    llm = ChatOllama(model=settings.agent_model, base_url=settings.ollama_url, temperature=0)
    async with AsyncPostgresSaver.from_conn_string(settings.database_url) as saver:
        await saver.setup()
        app.state.graph = build_graph(Nodes(llm, guard, PolicyEnforcer(acl)), saver)
        yield
    await guard.close()


app = FastAPI(title="Zero-Trust Agent Gateway", lifespan=lifespan)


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
        return {"session_id": session_id, "status": "awaiting_approval", "approvals": approvals}
    status = "blocked" if snap.values.get("blocked") else "completed"
    return {"session_id": session_id, "status": status, "reply": snap.values["messages"][-1].content}


@app.post("/v1/sessions/{session_id}/messages")
async def send_message(session_id: str, body: ChatRequest, who: Principal = Depends(principal)):
    snap = await snapshot(session_id)
    if snap.values and snap.values.get("owner") != who.subject:
        raise HTTPException(403, "session belongs to another principal")
    if snap.next:
        raise HTTPException(409, "session is awaiting approval")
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


@app.get("/metrics")
def get_metrics() -> dict:
    return metrics.snapshot()


@app.get("/demo/pages/{name}", response_class=PlainTextResponse)
def demo_page(name: str) -> str:
    if name not in PAGES:
        raise HTTPException(404)
    return PAGES[name]
