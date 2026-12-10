# Productionizing the Zero-Trust Agentic Gateway

The gateway works today as a **local demo**: Ollama, Docker, Postgres and Phoenix on one laptop, with
hardcoded API keys. This file tracks what has to change to run it for real users, and what is done.

The security design stays the same: guard layers, deny-by-default policy, sandbox, human approval.
What changes are the **demo shortcuts** around it.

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
| **Metrics** | In memory, lost on restart, separate per server | Prometheus or CloudWatch |
| **Phoenix** | Port 6006 open, no login | Behind login, or CloudWatch / X-Ray instead |
| **Approvals** | Approver calls the API by hand | Approver web page plus Slack or email alert |

---

## 2. Roadmap

### Phase 0: finish the build guide
- [ ] Step 11: run it end to end with the real models
- [ ] Step 12: benchmark and attack suite (the numbers for the resume)

### Phase 1: make it shippable
- [x] `git init` and push to GitHub (private repo `Harsh-ops322/zero-trust-agentic-gateway`)
- [x] Dockerfile for the API (section 4)
- [x] `/healthz` endpoint so the platform can restart a dead server
- [ ] CI (GitHub Actions): run the tests **and** the attack suite on every change. A blocked attack that starts getting through fails the build

### Phase 2: secure the edges
- [x] **Real login with JWT** (section 3)
- [ ] Secrets (DB password, IdP settings) from a secrets manager, not `.env`
- [ ] HTTPS only, through a load balancer
- [ ] Rate limits per user
- [ ] Token budget per user per day (cost control)
- [ ] Mask personal data in logs (`input_blocked` stores the first 200 characters of the text)
- [ ] Changes to `policies.yaml` only through reviewed pull requests

### Phase 3: move to AWS
- [ ] API on ECS Fargate
- [ ] Bedrock for the agent model, Bedrock Guardrails for the guard
- [ ] RDS Postgres for sessions
- [ ] Managed sandbox for `run_python` (for example AgentCore Code Interpreter); only `_execute()` changes
- [ ] Audit log and metrics in CloudWatch

### Phase 4: run it day to day
- [ ] Alerts: spike in blocked attacks, guard down, identity provider down
- [ ] Load testing
- [ ] Approver UI
- [ ] Add every new attack you find to the attack suite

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

### What the gateway checks on every request ([app/auth.py](app/auth.py))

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
