# Using `zt-guard` as a library

A zero-trust layer for AI agents that call tools. You keep your own agent, model and tools.
`zt-guard` sits between them and decides what is allowed.

```
user prompt ─► guard.scan ─► your agent ─► guard.run(role, tool, args) ─► your tool
                                                │
                       deny / needs approval / run, then scan the output and mark it untrusted
```

## What you get

| Piece | What it does |
|---|---|
| `Guard.scan(text)` | Blocks prompt injection: regex rules, base64 and invisible-character tricks, plus optional Llama Guard and Prompt Guard models |
| `Guard.run(role, tool, args)` | Checks the call against a role policy, validates the arguments, optionally asks a human, runs the tool, scans its output |
| Policy file | Deny by default. Per role and per tool: allowed hosts, tables, limits, `require_approval` |
| `JwtVerifier` | Checks login tokens from any OIDC provider: pinned `RS256`, issuer, audience, expiry, exactly one role |
| `RateLimiter`, `TokenBudget` | Per-user request and daily token limits |
| `mask_text`, `security_event` | Masks emails, cards, phones and tokens, and sends every security event to sinks you choose |

## Install

```bash
pip install zt-guard
pip install "zt-guard[postgres]"
```

| Extra | Adds |
|---|---|
| `postgres` | Approval queue stored in Postgres |
| `prompt-guard` | Meta Prompt Guard 2 (pulls in torch) |
| `email` | `EmailStr` support in tool arguments |

Needs Python 3.11 or newer.

## Use it

```python
from pydantic import Field
from zt_guard import Guard, Strict, ToolSpec

class RefundArgs(Strict):
    order_id: int = Field(ge=1)
    amount: float = Field(gt=0, le=10_000)

async def refund(args: RefundArgs) -> str:
    return f"refunded {args.amount}"

def within_limit(args, rule):
    return ("allow", "ok") if args.amount <= rule["max_amount"] else ("deny", "above your limit")

guard = Guard(
    tools=[ToolSpec("refund", "Refund an order.", RefundArgs, authorize=within_limit, run=refund)],
    policy={"roles": {"support": {"tools": {"refund": {"max_amount": 100}}}}},
)

verdict = await guard.scan(user_text)
outcome = await guard.run("support", "refund", {"order_id": 1, "amount": 50})
```

`outcome.status` is one of:

| Status | Meaning | What to give your model |
|---|---|---|
| `ok` | Ran. `content` is wrapped in `<untrusted>` tags | `content` |
| `denied` | Policy said no | `content` (starts with `SECURITY_VIOLATION`) |
| `needs_approval` | Role requires a human | Park the call, or pass `approve=` an async function |
| `error` | The tool failed or had bad arguments | `content` |
| `withheld` | The output failed the scan | `content` |

The full runnable version is [examples/quickstart.py](https://github.com/Harsh-ops322/zero-trust-agentic-gateway/blob/main/examples/quickstart.py).

## Rules for it to be worth anything

- **Route every tool call through `guard.run`.** A tool the agent can reach any other way is not guarded.
- **Keep real credentials out of the agent.** Only the tool functions you give the guard should hold them.
- **Give each call a real role.** Take it from a verified login token (`JwtVerifier`), never from the model.
- **Models are off by default.** With no config, `scan` uses the built-in rules only. Turn on
  the model layers (see below). If a model layer is on and fails, the request is blocked, not allowed.
- **The rules catch known phrasings, not everything.** See [attacks/corpus.yaml](https://github.com/Harsh-ops322/zero-trust-agentic-gateway/blob/main/attacks/corpus.yaml) for what is and is not caught.

## What the extras need

| Extra | What it needs from you |
|---|---|
| Llama Guard model scan | Ollama installed, plus `ollama pull llama-guard3:1b` |
| Prompt Guard model scan | `pip install "zt-guard[prompt-guard]"`, which downloads a model |
| Real login (`JwtVerifier`) | Your own identity provider (Keycloak, Auth0, Okta) |
| Approvals that survive a restart | A Postgres database, via `pip install "zt-guard[postgres]"` |

What you still do yourself:

- **Say who is calling.** The library does not log users in. Pass the role from a verified token to `guard.run`.
- **Route every tool call through `guard.run`.** A tool the agent can reach another way is not guarded.
- **Write the approval step.** The library says a call needs approval. You decide how a human answers (Slack, a web page, a prompt).

## Turn on the model layers

```python
from zt_guard import Guard, GuardConfig, GuardPipeline

guard = Guard(
    tools=TOOLS,
    policy=POLICY,
    pipeline=GuardPipeline(GuardConfig(enable_llama_guard=True, ollama_url="http://localhost:11434")),
)
```

Llama Guard runs through [Ollama](https://ollama.com): `ollama pull llama-guard3:1b` first.

## Listen to events

```python
from zt_guard import add_event_sink

add_event_sink(lambda kind, fields: print(kind, fields))
```

Events are `input_blocked`, `tool_denied`, `human_decision`, `auth_failed`, and so on, already masked.

## This repo also contains a demo service

[app/](https://github.com/Harsh-ops322/zero-trust-agentic-gateway/tree/main/app) is a FastAPI gateway built on the library: LangGraph agent, Keycloak login, Postgres
sessions, approver page. [productionize.md](https://github.com/Harsh-ops322/zero-trust-agentic-gateway/blob/main/productionize.md) tracks it.
