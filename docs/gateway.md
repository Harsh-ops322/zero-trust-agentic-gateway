# Running the gateway

The gateway is a FastAPI service that puts an agent (LangGraph, a local Ollama model and four demo
tools) behind the `zt_guard` library, with real login and human approval.

## What you need

- Python 3.12 and Docker
- [Ollama](https://ollama.com) with two models: `qwen2.5:7b` (the agent) and `llama-guard3:1b` (the safety guard)
- Free ports: 5434 (Postgres), 8080 (Keycloak), 6006 (Phoenix), 8000 (API)

## First run

```bash
python -m venv .venv && source .venv/bin/activate
pip install -r requirements-dev.txt

python -m scripts.make_dev_secrets             # fills .env with random dev passwords
docker compose up -d postgres keycloak phoenix  # Keycloak takes about 30 s on first start
docker build -t zt-sandbox:latest sandbox/      # image used by the run_python tool
ollama pull qwen2.5:7b && ollama pull llama-guard3:1b
python -m scripts.seed_db                       # demo SQLite data
python run.py                                   # API on http://127.0.0.1:8000
```

Then, in another terminal:

```bash
TOKEN=$(python -m scripts.get_token alice)      # asks for alice's password from .env (ZT_ALICE_PASSWORD)

curl -s http://127.0.0.1:8000/v1/sessions/demo-1/messages \
  -H "Authorization: Bearer $TOKEN" -H "Content-Type: application/json" \
  -d '{"message": "Show the 3 most recent paid orders"}'
```

Tokens last 5 minutes. Fetch a new one when you get `401`.

## Users and roles

| User | Role | Can do | Password in `.env` |
|---|---|---|---|
| alice, dave | analyst | Read `orders` and `products` (50 rows), fetch allowlisted web pages, run sandboxed Python | `ZT_ALICE_PASSWORD`, `ZT_DAVE_PASSWORD` |
| bob | admin | Everything an analyst can, plus `users` (never `password_hash`) up to 500 rows, and email to `example.com` with approval | `ZT_BOB_PASSWORD` |
| carol | approver | No tools. Approves or rejects other people's risky actions | `ZT_CAROL_PASSWORD` |

The rules live in [app/policy/policies.yaml](../app/policy/policies.yaml).

## API

| Method and path | Who | What it does |
|---|---|---|
| `POST /v1/sessions/{id}/messages` | Any signed-in user | Send a message. Returns `completed`, `blocked` or `awaiting_approval` |
| `GET /v1/sessions/{id}` | Owner, or an approver | Current state of a session |
| `POST /v1/sessions/{id}/approvals` | Approver, not for their own session | Body `{"decisions": {"<call id>": "approve" or "reject"}}` |
| `GET /v1/approvals/pending` | Approver | Everything waiting for a decision |
| `GET /approver` | Anyone (the page signs you in) | Approver web page |
| `GET /healthz` | Anyone | Liveness, used by the Docker health check |
| `GET /metrics`, `GET /metrics/prometheus` | Bearer `METRICS_TOKEN` when set | Counters and latency |

Status codes you will meet: `401` bad or missing token, `403` not allowed or not your session,
`409` the session is waiting for approval, `429` rate limit or token budget (read `Retry-After`),
`503` the identity provider is unreachable.

## Approving a risky action

1. Bob asks the agent to email someone. The reply is `awaiting_approval` with a call id.
2. Carol opens `/approver`, signs in through Keycloak, sees the request with its arguments, and chooses
   approve or reject. Or she calls the approvals endpoint directly.
3. The session resumes with her decision. If `APPROVAL_WEBHOOK_URL` is set, a Slack-style message is
   posted when a new request appears.

## Settings

All settings are environment variables, normally in `.env` (see [.env.example](../.env.example)).
Any of `DATABASE_URL`, `DEV_API_KEYS`, `METRICS_TOKEN` and `APPROVAL_WEBHOOK_URL` can instead be read
from a file by setting the same name with `_FILE`, for example `DATABASE_URL_FILE=/run/secrets/db`.

| Variable | Default | Meaning |
|---|---|---|
| `AUTH_MODE` | `jwt` | `jwt` for real login. `api_key` is for local demos and load tests only |
| `JWT_ISSUER`, `JWT_AUDIENCE`, `JWT_JWKS_URL`, `JWT_ROLES_CLAIM` | Local Keycloak | Where tokens come from and how roles are read |
| `ENABLE_LLAMA_GUARD`, `GUARD_MODEL` | `true`, `llama-guard3:1b` | Model-based input and output guard. If it is down, requests are blocked |
| `ENABLE_PROMPT_GUARD` | `false` | Meta Prompt Guard 2. Needs `pip install -r requirements-promptguard.txt` |
| `AGENT_MODEL`, `OLLAMA_URL` | `qwen2.5:7b`, `http://localhost:11434` | The agent model |
| `RATE_LIMIT_PER_MINUTE` | `60` | Per user. `0` is off |
| `DAILY_TOKEN_BUDGET` | `200000` | Per user per UTC day. `0` is unlimited |
| `REQUIRE_HTTPS` | `false` | Refuse plain HTTP (health and metrics excepted) and send HSTS |
| `ENVIRONMENT` | `development` | With `production` the server refuses to start on dev settings |
| `METRICS_TOKEN` | set by `make_dev_secrets` | Bearer token for the metrics endpoints |
| `SANDBOX_NO_NEW_PRIVILEGES` | `true` | Set to `false` only if your Docker (for example the snap package) rejects the flag |

## The HTTPS stack

```bash
docker compose --profile edge up -d --build   # adds gateway, Caddy (HTTPS) and Prometheus
```

- API and approver page: `https://localhost:8443` (Caddy's own certificate, so use `-k`).
- Prometheus and its alert rules: http://localhost:9090. Alerts cover a down gateway, a down guard, a
  down identity provider, and spikes in blocked prompts, denied tools and failed logins.
- `/metrics` is hidden from the outside by Caddy.
- The Keycloak realm is only imported when it does not exist yet. After editing
  `keycloak/zt-realm.json`, run `docker compose rm -sf keycloak` and start it again.

The container cannot run `run_python`, because there is no Docker inside it. Run the API on the host
if you need that tool.

## Checking your changes

```bash
python -m pytest -q                       # tests (Postgres ones need TEST_DATABASE_URL)
python -m scripts.attack_suite            # attack suite
python -m scripts.load_test --auth api_key --secret "<analyst key>"   # needs AUTH_MODE=api_key
python -m scripts.sandbox_check           # probes the code sandbox
```

To add an attack, append a case to [attacks/corpus.yaml](../attacks/corpus.yaml). Mark cases the rules
cannot catch yet with `status: known_gap`. The suite fails the build only for enforced cases.

## Troubleshooting

| Symptom | Likely cause |
|---|---|
| Every request returns `blocked` with `guard_unavailable` | Ollama is not running, or `llama-guard3:1b` is not pulled. The guard fails closed |
| `401` right after it worked | The token expired (5 minutes) |
| `503 identity provider unavailable` | Keycloak is down or still starting |
| `409 session is awaiting approval` | An approver has not decided yet |
| Postgres connection refused | Compose maps Postgres to `localhost:5434`, not 5432 |
| `run_python` reports sandbox unavailable | Docker is not reachable, or the `zt-sandbox` image is not built |
