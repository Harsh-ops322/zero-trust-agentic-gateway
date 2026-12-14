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
pip install "zt-guard[postgres]"      # approval queue in Postgres
pip install "zt-guard[prompt-guard]"  # Meta Prompt Guard 2 (pulls in torch)
pip install "zt-guard[email]"         # if your tool arguments use EmailStr
```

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

The full runnable version is [examples/quickstart.py](../examples/quickstart.py).

## Rules for it to be worth anything

- **Route every tool call through `guard.run`.** A tool the agent can reach any other way is not guarded.
- **Keep real credentials out of the agent.** Only the tool functions you give the guard should hold them.
- **Give each call a real role.** Take it from a verified login token (`JwtVerifier`), never from the model.
- **Models are off by default.** With no config, `scan` uses the built-in rules only. Turn on
  `GuardConfig(enable_llama_guard=True, ...)` for the model layers. If a model layer is on and fails,
  the request is blocked, not allowed.
- **The rules catch known phrasings, not everything.** See [attacks/corpus.yaml](../attacks/corpus.yaml) for what is and is not caught.

## Listen to events

```python
from zt_guard import add_event_sink

add_event_sink(lambda kind, fields: print(kind, fields))
```

Events are `input_blocked`, `tool_denied`, `human_decision`, `auth_failed`, and so on, already masked.

## This repo also contains a demo service

[app/](../app/) is a FastAPI gateway built on the library: LangGraph agent, Keycloak login, Postgres
sessions, approver page. [productionize.md](../productionize.md) tracks it.
