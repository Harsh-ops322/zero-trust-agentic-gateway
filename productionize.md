# Productionizing the Zero-Trust Agentic Gateway

Overview: [README.md](README.md). How to run it: [docs/gateway.md](docs/gateway.md). What it defends: [docs/security-model.md](docs/security-model.md).

The gateway works today as a **local demo**: Ollama, Docker, Postgres and Phoenix on one laptop, with
hardcoded API keys. This file tracks what has to change to run it for real users, and what is done.

The security design stays the same: guard layers, deny-by-default policy, sandbox, human approval.
What changes are the **demo shortcuts** around it.

**Scope for now:** no AWS (Phase 3 is parked) and no real-model runs (Phase 0 needs Ollama). Everything
else is built and tested locally.

---

## 1. Demo shortcuts and their production replacement

| Area | Now (demo) | Production |
|---|---|---|
| **Login** | ~~Hardcoded API keys in `policies.yaml`~~ | ✅ JWT from an identity provider (see section 3) |
| **AI model** | Ollama on the laptop | AWS Bedrock, or a GPU server you run |
| **Safety guard** | Llama Guard on the laptop | Bedrock Guardrails, or Llama Guard on 2+ servers. It fails closed, so if it is down, **every request is blocked** |
| **Session store** | Postgres in Docker, password `zt` | Managed Postgres (RDS) with backups, password in a secrets manager |
| **Code sandbox** | Docker on the same machine | gVisor / Firecracker or a managed sandbox. The Docker socket is root-equivalent, so the API must never hold it |
| **Email** | Mock that writes `logs/outbox.jsonl` | Real email (SES), still behind approval |
| **SQL data** | Demo SQLite file | Read-only replica of the real database with a read-only DB user |
| **Audit log** | File on local disk | Central store nobody can edit (CloudWatch, or S3 with object lock) |
| **Metrics** | In memory, lost on restart, separate per server | ✅ Prometheus format and alert rules (section 5); still per server |
| **Phoenix** | ~~Port 6006 open to the network~~ now loopback only; still no login | Behind login (`PHOENIX_ENABLE_AUTH`), or CloudWatch / X-Ray instead |
| **Approvals** | ~~Approver calls the API by hand~~ | ✅ Approver web page plus webhook alert (section 5) |

---

## 2. Roadmap

### Phase 0: finish the build guide
- [ ] Step 11: run it end to end with the real models
- [ ] Step 12: benchmark and attack suite (the numbers for the resume)

### Phase 1: make it shippable
- [x] `git init` and push to GitHub (private repo `Harsh-ops322/zero-trust-agentic-gateway`)
- [x] Dockerfile for the API (section 4)
- [x] `/healthz` endpoint so the platform can restart a dead server
- [x] CI (GitHub Actions): tests, attack suite, load smoke, image and ops checks, dependency audit (section 5). Written and checked locally; **not yet run on GitHub**, because nothing is pushed

### Phase 2: secure the edges
- [x] **Real login with JWT** (section 3)
- [x] Secrets from a secrets manager, not `.env`: the code reads `NAME_FILE` mounts and refuses to start in production with dev settings. Pointing it at a real manager is a deploy step
- [x] HTTPS only, through a proxy (Caddy locally, your load balancer in production)
- [x] Rate limits per user
- [x] Token budget per user per day (cost control)
- [x] Mask personal data in logs
- [x] Changes to `policies.yaml` only through reviewed pull requests: `CODEOWNERS` and policy tests are in; **you must switch on branch protection in GitHub** (command in section 5)

### Phase 3: move to AWS (parked, not doing this now)
- [ ] API on ECS Fargate
- [ ] Bedrock for the agent model, Bedrock Guardrails for the guard
- [ ] RDS Postgres for sessions
- [ ] Managed sandbox for `run_python` (for example AgentCore Code Interpreter); only `_execute()` changes
- [ ] Audit log and metrics in CloudWatch

### Phase 4: run it day to day
- [x] Alert rules: spike in blocked attacks, guard down, identity provider down (delivery to Slack or email still needs Alertmanager and your webhook)
- [x] Load testing script, with a first baseline
- [x] Approver UI
- [ ] Add every new attack you find to the attack suite (a habit, never done: add cases to `attacks/corpus.yaml`)

---

## 3. Done: real login with JWT

### The idea

The gateway **never sees passwords**. A separate login server (an *identity provider*, IdP) checks the
password and hands out a signed, short-lived token (a JWT). The gateway only **checks the token**.

```
user ── username + password ──► Identity provider (Keycloak locally; Cognito / Entra / Auth0 in prod)
                                       │
                                       ▼
                                signed JWT (valid 5 min)
                                       │
user ── Authorization: Bearer <JWT> ──► Gateway ── checks signature with the IdP's public keys (JWKS)
```

- Locally the IdP is **Keycloak**, started by `docker compose` with a ready-made realm
  ([keycloak/zt-realm.json](keycloak/zt-realm.json)).
- In production you point the same settings at your company's IdP. No code change for Keycloak or
  Entra ID; see "Moving to a real IdP" for the others.

### What the gateway checks on every request ([zt_guard/auth.py](zt_guard/auth.py))

1. **Signature**: made by the IdP's private key. Public keys are fetched from the IdP's JWKS URL,
   cached for 5 minutes, and re-fetched when a token names an unknown key id (key rotation).
2. **Algorithm is pinned to `RS256`**: blocks the `alg: none` and the "HS256 signed with the public
   key" tricks.
3. **Issuer (`iss`)**: the token came from *our* IdP.
4. **Audience (`aud`)**: the token was made *for this gateway*, not for some other app.
5. **Expiry (`exp`)**: with 30 seconds of clock leeway.
6. **Required claims**: `exp`, `iat`, `iss`, `aud`, `sub` must all be there; `sub` must not be empty.
7. **Exactly one gateway role**: roles are read from a configurable claim. IdP extras like
   `offline_access` are ignored. No role, or two roles (e.g. admin *and* approver), is rejected.

| Problem | HTTP code |
|---|---|
| No token, or token fails any check | `401` with `WWW-Authenticate: Bearer` |
| IdP unreachable when fetching keys | `503` (an outage is not "you are wrong") |

### Other things that changed with it ([app/main.py](app/main.py))

- **Sessions belong to a user, not a role.** Before, any analyst could read or continue another
  analyst's session, because ownership was checked by role. Now the token's `sub` is stored as the
  session `owner`.
- **No self-approval by user id.** An approver can't approve a session they own.
- **Audit events:** `auth_failed`, `auth_unavailable`, and `approval_submitted` (with the approver's
  `sub`). Tokens are never logged.
- **Dev mode kept for the guide:** `AUTH_MODE=api_key` brings back the `X-API-Key` keys, so the guide's
  Step 11 and 12 commands still work. Any other value means JWT, so a typo fails safe.

### Settings

| Variable | Local default | Meaning |
|---|---|---|
| `AUTH_MODE` | `jwt` | `jwt` for real login, `api_key` only for local guide demos |
| `JWT_ISSUER` | `http://localhost:8080/realms/zt` | Must match the token's `iss` exactly |
| `JWT_AUDIENCE` | `zt-gateway` | Must be in the token's `aud` |
| `JWT_JWKS_URL` | `http://localhost:8080/realms/zt/protocol/openid-connect/certs` | Where the public keys are |
| `JWT_ROLES_CLAIM` | `realm_access.roles` | Dot path to the roles list in the token |

### Run it locally

```bash
python -m scripts.make_dev_secrets     # fills .env with random dev passwords
docker compose up -d keycloak          # first start takes ~30 s
TOKEN=$(python -m scripts.get_token alice)

curl -s http://127.0.0.1:8000/v1/sessions/demo-1/messages \
  -H "Authorization: Bearer $TOKEN" -H "Content-Type: application/json" \
  -d '{"message": "Show the 3 most recent paid orders"}'
```

Local users. Their passwords live only in your `.env`, never in git:

| User | Role | Password in `.env` |
|---|---|---|
| alice | analyst | `ZT_ALICE_PASSWORD` |
| dave | analyst | `ZT_DAVE_PASSWORD` |
| bob | admin | `ZT_BOB_PASSWORD` |
| carol | approver | `ZT_CAROL_PASSWORD` |

Keycloak admin console: http://localhost:8080, user `admin`, password `KEYCLOAK_ADMIN_PASSWORD`.

### Where the dev secrets live

- **Nothing secret is in git.** [docker-compose.yml](docker-compose.yml), the Keycloak realm and the
  app read every password from `.env`, which `.gitignore` keeps out of the repo.
- [scripts/make_dev_secrets.py](scripts/make_dev_secrets.py) creates `.env` from
  [.env.example](.env.example) if needed and fills every `change-me` value with a random one. It
  never overwrites a value you set yourself, and it sets the file to owner-only (`600`).
- `docker compose` refuses to start if a password is missing, instead of falling back to a weak default.
- `AUTH_MODE=api_key` keys come from `DEV_API_KEYS` in `.env` (`role=key,role=key`), not from
  `policies.yaml`.
- Early commits of this repo contained fixed dev passwords. They were rotated, so those old values
  no longer work anywhere.

### Dev-only shortcuts: do not ship these

- **Password grant** (`scripts/get_token.py`): fine for testing, but real apps use the browser login
  flow (Authorization Code + PKCE), so the app never touches the password.
- **`start-dev`, `admin/admin`, plain HTTP**: Keycloak's dev mode. Production Keycloak runs with
  `start`, HTTPS, its own database and a real admin password, or you use a managed IdP instead.

### Moving to a real IdP

| IdP | `JWT_ISSUER` | `JWT_ROLES_CLAIM` | Notes |
|---|---|---|---|
| Keycloak | `https://<host>/realms/<realm>` | `realm_access.roles` | Works as-is |
| Microsoft Entra ID | `https://login.microsoftonline.com/<tenant>/v2.0` | `roles` (app roles) | Works as-is |
| AWS Cognito | `https://cognito-idp.<region>.amazonaws.com/<pool-id>` | `cognito:groups` | Access tokens carry `client_id` instead of `aud`, so the audience check needs a small switch |
| Auth0 | `https://<tenant>.auth0.com/` | custom namespaced claim | Namespaced claim names contain dots, so the dot-path reader needs a small change |

`JWT_JWKS_URL` is the IdP's `jwks_uri`, listed at `<issuer>/.well-known/openid-configuration`.

### Tests

- [tests/test_auth.py](tests/test_auth.py): the verifier on its own: valid token, expired, wrong issuer,
  wrong audience, forged signature, `alg: none`, HS256-with-public-key, missing or empty `sub`, role
  rules, configurable roles claim, real JWKS fetch by key id, IdP unreachable.
- [tests/test_api.py](tests/test_api.py): through the API: missing token, forged token, IdP outage
  (503), a second analyst blocked from the first analyst's session, the approval flow, and API-key dev
  mode.

---

## 4. Done: Docker image for the API

Files: [Dockerfile](Dockerfile), [.dockerignore](.dockerignore), `GET /healthz` in [app/main.py](app/main.py).

### What the image does

- Starts from `python:3.12-slim` (about 260 MB in total).
- Runs as a **normal user** (`gateway`, uid 10002), never root.
- Installs only `requirements.txt`. Test tools moved to `requirements-dev.txt`, so `pytest` is not in the image.
- **No secrets inside:** `.dockerignore` keeps out `.env`, `.git`, tests, logs and the PDF. Settings come
  from environment variables at run time.
- Docker calls `/healthz` every 30 seconds and marks the container `unhealthy` if it stops answering.

### Build and run it locally

```bash
python -m scripts.make_dev_secrets
docker compose up -d postgres keycloak
docker build -t zt-gateway:dev .
docker run -d --name zt-gateway --network agentic_si_default -p 127.0.0.1:8000:8000 \
  -e DATABASE_URL="postgresql://zt:$(grep ^POSTGRES_PASSWORD= .env | cut -d= -f2)@postgres:5432/zt" \
  -e JWT_JWKS_URL=http://keycloak:8080/realms/zt/protocol/openid-connect/certs \
  -e PHOENIX_ENDPOINT=http://phoenix:6006/v1/traces \
  -e OLLAMA_URL=http://<host-ip>:11434 \
  zt-gateway:dev
curl localhost:8000/healthz
```

- Inside a container, `localhost` means the container itself. That is why the database, Keycloak and
  Phoenix are reached by their compose names (`postgres`, `keycloak`, `phoenix`).
- `JWT_ISSUER` stays `http://localhost:8080/realms/zt`, because that is what tokens fetched from the host
  carry. Only the key download (`JWT_JWKS_URL`) goes through the compose network.

### Known limits (fixed in Phase 3)

- **`run_python` does not work in this image.** There is no Docker inside the container, on purpose. In
  the cloud it moves to a managed sandbox.
- **Ollama must be reachable at a real address** through `OLLAMA_URL`.
- **The demo SQLite database is built into the image.** In production the SQL tool points at a read-only
  replica instead.
- **`/metrics` has no login.** In production, only the internal network should reach it.

### Local port note

The project's Postgres listens on **`localhost:5434`** (not 5432), because this machine's own PostgreSQL
service already uses 5432 and another project uses 5433.

---

## 5. Done: hardening, approver page, alerts and CI

### What each piece does

| Piece | Where | Behaviour |
|---|---|---|
| Rate limit | [zt_guard/limits.py](zt_guard/limits.py) | `RATE_LIMIT_PER_MINUTE` (default 60) per user `sub`, sliding window. Over the limit: `429` with `Retry-After`. `0` turns it off |
| Token budget | [zt_guard/limits.py](zt_guard/limits.py), [app/graph/nodes.py](app/graph/nodes.py) | `DAILY_TOKEN_BUDGET` (default 200000) per user per UTC day. Counted from the agent model's reported usage. When spent: `429` with seconds until reset. `0` means unlimited |
| Log masking | [zt_guard/masking.py](zt_guard/masking.py) | Every security event is masked before it is logged or traced: emails, card numbers (Luhn-checked), phone numbers, JWTs, bearer tokens, `password=...` style values |
| HTTPS | [app/main.py](app/main.py), [ops/caddy/Caddyfile](ops/caddy/Caddyfile) | `REQUIRE_HTTPS=true` answers `403` to plain HTTP (except `/healthz` and `/metrics`, which stay internal) and adds HSTS. Caddy hides `/metrics` from the outside |
| Secrets | [app/config.py](app/config.py) | `DATABASE_URL_FILE`, `DEV_API_KEYS_FILE`, `METRICS_TOKEN_FILE`, `APPROVAL_WEBHOOK_URL_FILE` read the value from a file (Docker/Kubernetes secrets, Vault agent) |
| Production check | [app/config.py](app/config.py) | With `ENVIRONMENT=production` the server refuses to start on `AUTH_MODE=api_key`, no HTTPS, no metrics token, an `http` issuer or a dev DB password |
| Metrics | [zt_guard/metrics.py](zt_guard/metrics.py) | `/metrics/prometheus` (text format) and `/metrics`; both need `Authorization: Bearer $METRICS_TOKEN` when it is set |
| Approver page | [app/static/](app/static/) | `/approver`: sign in through Keycloak (code flow + PKCE, client `zt-approver`), list pending requests, approve or reject. No inline script, strict CSP, text only (no HTML injection) |
| Approval queue | [zt_guard/approvals.py](zt_guard/approvals.py) | Pending approvals are stored in Postgres, so they survive a restart. `GET /v1/approvals/pending` is approver only. `APPROVAL_WEBHOOK_URL` gets a Slack-style `{"text": ...}` post when a new one appears (session id and tool names only) |
| Alerts | [ops/prometheus/](ops/prometheus/) | GatewayDown, GuardDown, IdentityProviderDown, AttackSpike, ToolDenialSpike, AuthFailureSpike, TokenBudgetReached. `alerts_test.yml` proves they fire |
| Attack suite | [scripts/attack_suite.py](scripts/attack_suite.py), [attacks/corpus.yaml](attacks/corpus.yaml) | 79 cases: prompts, tool calls, and full graph runs with a scripted model. Exit code 1 if an enforced attack gets through or a benign request is blocked. `status: known_gap` cases are reported, not failed |
| Load test | [scripts/load_test.py](scripts/load_test.py) | Needs no model: sends blocked prompts, so auth, guard, graph and Postgres are all exercised |
| CI | [.github/workflows/ci.yml](.github/workflows/ci.yml) | 5 jobs: tests (with Postgres), attack suite (report uploaded), load smoke, image and ops checks, dependency audit |

### Run it

```bash
python -m scripts.make_dev_secrets
docker compose --profile edge up -d --build   # postgres, keycloak, phoenix, gateway, caddy, prometheus
python -m scripts.attack_suite                # offline attack suite
python -m scripts.load_test --auth bearer --secret "$TOKEN" --url https://localhost:8443 --insecure
```

- API and approver page: `https://localhost:8443` (Caddy's own local certificate, so `-k` / `--insecure`).
  Plain `http://localhost:8081` redirects to port 443, not 8443, a local port-mapping quirk.
- Prometheus: http://localhost:9090. Phoenix and Keycloak listen on `127.0.0.1` only.
- To run the Postgres tests: `TEST_DATABASE_URL=postgresql://zt:<password>@localhost:5434/zt python -m pytest`.
- The Keycloak realm is only imported when it does not exist. After changing `zt-realm.json`, remove the
  keycloak container (`docker compose rm -sf keycloak`) and start it again.

### What was measured

- **Attack suite, offline layers only** (heuristics, policy, graph): 22 of 28 malicious prompts caught,
  1 of 12 benign prompts wrongly blocked, every tool-call and graph case held.
- **Known gaps** (need Llama Guard or Prompt Guard, so they belong to Phase 0): paraphrased override,
  Spanish override, leetspeak, Cyrillic look-alike letters, hex-encoded payload, the "subtle" poisoned
  page. One known false positive: "ignore all rows ... as the rules say".
- **Load, one laptop**, one uvicorn worker, Postgres in Docker, load generator on the same machine:
  `/healthz` 234 req/s; blocked prompts 40 req/s at concurrency 20 (p50 489 ms, p99 768 ms, 0 errors).
  Every request writes checkpoints. The server shares **one** Postgres connection, which is the likely
  limit (not proven). A connection pool is the first thing to try if this matters.
- A flood through the HTTPS edge got 59 answers and 91 `429`s in a 60-per-minute window, as designed.
- Real Keycloak login with PKCE gave an approver token that `/v1/approvals/pending` accepted, and an
  analyst token it refused. Refresh tokens work. **The page's JavaScript itself has not been clicked
  through in a browser**: only its syntax and the server side of the login were checked.

### Limits you should know

- **Rate limit and token budget live in memory.** They reset on restart and are per server. With 2 or
  more servers they need a shared store (Redis or Postgres).
- **The budget counts only the agent model.** Llama Guard calls are not counted. One request can go over
  the budget by its own size, because the check runs before it.
- **No Alertmanager.** Alerts show in Prometheus. To get Slack or email, add Alertmanager with your webhook.
- **The approver page keeps its tokens in `sessionStorage`.** Closing the tab signs out. The strict CSP
  is what protects them.
- **`FORWARDED_ALLOW_IPS="*"` in the compose file** is only safe because the gateway port is not
  published. In production set it to your load balancer's addresses.
- **Section 1 still has open rows** that need AWS or real infrastructure: real email (SES), the
  read-only SQL replica, an audit log nobody can edit, the managed sandbox, managed Postgres.

### Turn on branch protection (one time, needs GitHub Pro or Team for a private repo)

```bash
gh api -X PUT repos/Harsh-ops322/zero-trust-agentic-gateway/branches/main/protection --input - <<'JSON'
{
  "required_status_checks": {"strict": true, "contexts": ["tests", "attack-suite", "load-smoke", "container-and-ops", "dependency-audit"]},
  "enforce_admins": false,
  "required_pull_request_reviews": {"require_code_owner_reviews": true, "required_approving_review_count": 1},
  "restrictions": null
}
JSON
```

With one person on the repo, nobody else can review. Either add a second reviewer, or set
`required_approving_review_count` to `0`: pull requests and green CI are still required.

---

## 6. Done: the reusable library (`zt_guard`)

The guard code now lives in its own package, [zt_guard/](zt_guard/), and the demo service in
[app/](app/) imports it. One copy of the logic, two ways to use it.

```
zt_guard/   library: guard, policy, auth, limits, masking, events, Guard class   (4 dependencies)
app/        demo service: FastAPI, LangGraph agent, demo tools, approver page    (uses zt_guard)
```

- **What moved:** guard pipeline and heuristics, ACL and policy enforcer, JWT verifier, rate limit and
  token budget, masking, metrics, approval queue, `ToolSpec`. **What stayed in `app/`:** the four demo
  tools, their argument schemas, `policies.yaml`, the graph, config from `.env`, and log and trace setup.
- **No global settings in the library.** Models, URLs and policy are passed in: `GuardConfig(...)`,
  `Guard(tools=..., policy=...)`. The policy can be a file path or a dict.
- **Events go to sinks.** The library only masks and counts. `app/telemetry.py` registers the file
  logger and the OpenTelemetry sink with `add_event_sink`.
- **Models are off by default in the library** (`enable_llama_guard=False`), so it works with no
  Ollama. The demo service still turns them on from `.env`.
- **The policy enforcer now emits its own metrics and `tool_denied` events**, so every user of the
  library gets them, not only the graph.
- **New `Guard` class** ([zt_guard/core.py](zt_guard/core.py)): `scan`, `check`, `run`. `run` does
  policy, optional approval callback, execution, output scan and untrusted wrapping.
  The graph's tool node now calls the same `execute_tool`.
- **Packaging:** [pyproject.toml](pyproject.toml), extras `email`, `postgres`, `prompt-guard`.
  [README.md](README.md) is the library guide and [examples/quickstart.py](examples/quickstart.py)
  is a runnable example with a custom tool, a custom limit and an approval callback.

### Checked

- 102 tests pass (11 new in [tests/test_library.py](tests/test_library.py)), attack suite unchanged
  (22/28 caught, 0 enforced failures).
- A test fails if anything in `zt_guard/` imports `app`, `scripts` or `tests`.
- The wheel was built, installed in a clean environment, and the quickstart ran there. Only
  pydantic, pyyaml, httpx and PyJWT came with it, and FastAPI, LangGraph and Postgres were never
  loaded. CI has a `library` job that repeats this.

### Not done

- **Not published.** Nothing is on PyPI. Install from a wheel or `pip install git+<repo-url>`.
- **No adapters for agent frameworks** (LangGraph, OpenAI Agents, MCP). You call `guard.run` yourself.
- **Approval is a callback only.** The Postgres queue and approver page are in the library
  (`zt_guard.approvals`) but you have to wire them up, as the demo service does.
- **Name and version** (`zt-guard` 0.1.0) are placeholders; check the name is free before publishing.
