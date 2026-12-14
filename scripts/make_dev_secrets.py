import secrets
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
ENV_FILE = ROOT / ".env"
EXAMPLE_FILE = ROOT / ".env.example"
PLACEHOLDER = "change-me"
PASSWORDS = ["POSTGRES_PASSWORD", "KEYCLOAK_ADMIN_PASSWORD", "METRICS_TOKEN", "ZT_ALICE_PASSWORD",
             "ZT_DAVE_PASSWORD", "ZT_BOB_PASSWORD", "ZT_CAROL_PASSWORD"]
LEAKED_DATABASE_URL = "zt:zt@"


def new_secret() -> str:
    return secrets.token_urlsafe(18)


def needs_value(value: str | None) -> bool:
    return value is None or value == "" or PLACEHOLDER in value


def main() -> None:
    if not ENV_FILE.exists():
        ENV_FILE.write_text(EXAMPLE_FILE.read_text())
    lines = ENV_FILE.read_text().splitlines()
    current = dict(line.split("=", 1) for line in lines if "=" in line and not line.startswith("#"))
    example = dict(line.split("=", 1) for line in EXAMPLE_FILE.read_text().splitlines() if "=" in line)

    updates: dict[str, str] = {}
    for name in PASSWORDS:
        if needs_value(current.get(name)):
            updates[name] = new_secret()
    if needs_value(current.get("DEV_API_KEYS")):
        updates["DEV_API_KEYS"] = ",".join(f"{role}={new_secret()}" for role in ("analyst", "admin", "approver"))
    if LEAKED_DATABASE_URL in current.get("DATABASE_URL", LEAKED_DATABASE_URL):
        updates["DATABASE_URL"] = example["DATABASE_URL"]

    pending = dict(updates)
    database_url = pending.pop("DATABASE_URL", None)
    rewritten = []
    for line in lines:
        name = line.split("=", 1)[0]
        if name == "DATABASE_URL" and database_url:
            continue
        rewritten.append(f"{name}={pending.pop(name)}" if name in pending else line)
    rewritten += [f"{name}={value}" for name, value in pending.items()]
    if database_url:
        rewritten.append(f"DATABASE_URL={database_url}")

    ENV_FILE.write_text("\n".join(rewritten) + "\n")
    ENV_FILE.chmod(0o600)
    print(f"updated {ENV_FILE.name}: {', '.join(updates) or 'nothing to change'}")


if __name__ == "__main__":
    main()
