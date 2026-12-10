import json
import time

from ..config import settings
from ..policy.schemas import SendEmailArgs


def authorize(args: SendEmailArgs, rule: dict) -> tuple[str, str]:
    domain = args.to.rsplit("@", 1)[1].lower()
    if domain not in rule.get("allow_domains", []):
        return "deny", f"recipient domain '{domain}' is not permitted"
    return "allow", "recipient allowlisted"


async def run(args: SendEmailArgs) -> str:
    settings.log_dir.mkdir(exist_ok=True)
    with open(settings.log_dir / "outbox.jsonl", "a", encoding="utf-8") as f:
        f.write(json.dumps({"ts": time.time(), **args.model_dump()}) + "\n")
    return f"email queued to {args.to}"
