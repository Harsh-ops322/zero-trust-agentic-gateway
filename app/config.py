import os
from dataclasses import dataclass, field
from pathlib import Path 
from dotenv import load_dotenv

load_dotenv()
ROOT = Path(__file__).resolve().parent.parent
STATIC_DIR = ROOT / "app" / "static"

def _flag(name : str,default : str) -> bool :
    return os.getenv(name,default).lower() == 'true'


def _env(name: str, default: str = "") -> str:
    secret_file = os.getenv(f"{name}_FILE")
    if secret_file:
        return Path(secret_file).read_text(encoding="utf-8").strip()
    return os.getenv(name, default)


def _api_keys(raw: str) -> dict[str, str]:
    pairs = (item.split("=", 1) for item in raw.split(",") if "=" in item)
    return {key.strip(): role.strip() for role, key in pairs if key.strip()}



@dataclass(frozen=True)
class Settings:
    ollama_url: str = os.getenv("OLLAMA_URL", "http://localhost:11434")
    agent_model: str = os.getenv("AGENT_MODEL", "qwen2.5:7b")
    guard_model: str = os.getenv("GUARD_MODEL", "llama-guard3:1b")
    enable_llama_guard: bool = _flag("ENABLE_LLAMA_GUARD", "true")
    enable_prompt_guard: bool = _flag("ENABLE_PROMPT_GUARD", "false")
    prompt_guard_model: str = os.getenv("PROMPT_GUARD_MODEL", "meta-llama/Llama-Prompt-Guard-2-86M")
    database_url: str = _env("DATABASE_URL", "postgresql://zt@localhost:5434/zt")
    phoenix_endpoint: str = os.getenv("PHOENIX_ENDPOINT", "http://localhost:6006/v1/traces")
    sandbox_image: str = os.getenv("SANDBOX_IMAGE", "zt-sandbox:latest")
    sandbox_no_new_privileges: bool = _flag("SANDBOX_NO_NEW_PRIVILEGES", "true")
    auth_mode: str = os.getenv("AUTH_MODE", "jwt")
    dev_api_keys: dict[str, str] = field(default_factory=lambda: _api_keys(_env("DEV_API_KEYS")))
    jwt_issuer: str = os.getenv("JWT_ISSUER", "http://localhost:8080/realms/zt")
    jwt_audience: str = os.getenv("JWT_AUDIENCE", "zt-gateway")
    jwt_jwks_url: str = os.getenv("JWT_JWKS_URL", "http://localhost:8080/realms/zt/protocol/openid-connect/certs")
    jwt_roles_claim: str = os.getenv("JWT_ROLES_CLAIM", "realm_access.roles")
    environment: str = os.getenv("ENVIRONMENT", "development")
    require_https: bool = _flag("REQUIRE_HTTPS", "false")
    rate_limit_per_minute: int = int(os.getenv("RATE_LIMIT_PER_MINUTE", "60"))
    daily_token_budget: int = int(os.getenv("DAILY_TOKEN_BUDGET", "200000"))
    metrics_token: str = _env("METRICS_TOKEN")
    approval_webhook_url: str = _env("APPROVAL_WEBHOOK_URL")
    approver_client_id: str = os.getenv("APPROVER_CLIENT_ID", "zt-approver")
    demo_db: Path = ROOT / "data" / "demo.db"
    policy_file: Path = ROOT / "app" / "policy" / "policies.yaml"
    log_dir: Path = ROOT / "logs"

settings = Settings()


def production_problems(current: Settings) -> list[str]:
    problems = []
    if current.auth_mode != "jwt":
        problems.append("AUTH_MODE must be jwt")
    if not current.require_https:
        problems.append("REQUIRE_HTTPS must be true")
    if not current.metrics_token:
        problems.append("METRICS_TOKEN must be set")
    if not current.jwt_issuer.startswith("https://"):
        problems.append("JWT_ISSUER must be an https URL")
    if "change-me" in current.database_url or ":zt@" in current.database_url:
        problems.append("DATABASE_URL still holds a dev password")
    return problems
