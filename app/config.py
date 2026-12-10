import os
from dataclasses import dataclass, field
from pathlib import Path 
from dotenv import load_dotenv

load_dotenv()
ROOT = Path(__file__).resolve().parent.parent

def _flag(name : str,default : str) -> bool :
    return os.getenv(name,default).lower() == 'true'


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
    database_url: str = os.getenv("DATABASE_URL", "postgresql://zt@localhost:5434/zt")
    phoenix_endpoint: str = os.getenv("PHOENIX_ENDPOINT", "http://localhost:6006/v1/traces")
    sandbox_image: str = os.getenv("SANDBOX_IMAGE", "zt-sandbox:latest")
    sandbox_no_new_privileges: bool = _flag("SANDBOX_NO_NEW_PRIVILEGES", "true")
    auth_mode: str = os.getenv("AUTH_MODE", "jwt")
    dev_api_keys: dict[str, str] = field(default_factory=lambda: _api_keys(os.getenv("DEV_API_KEYS", "")))
    jwt_issuer: str = os.getenv("JWT_ISSUER", "http://localhost:8080/realms/zt")
    jwt_audience: str = os.getenv("JWT_AUDIENCE", "zt-gateway")
    jwt_jwks_url: str = os.getenv("JWT_JWKS_URL", "http://localhost:8080/realms/zt/protocol/openid-connect/certs")
    jwt_roles_claim: str = os.getenv("JWT_ROLES_CLAIM", "realm_access.roles")
    demo_db: Path = ROOT / "data" / "demo.db"
    policy_file: Path = ROOT / "app" / "policy" / "policies.yaml"
    log_dir: Path = ROOT / "logs"

settings = Settings()
