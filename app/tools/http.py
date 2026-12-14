import httpx

from ..policy.schemas import HttpGetArgs
from zt_guard.tools import ToolError

MAX_CHARS = 20_000


def authorize(args: HttpGetArgs, rule: dict) -> tuple[str, str]:
    if args.url.host not in rule.get("allow_hosts", []):
        return "deny", f"host '{args.url.host}' is not in the allowlist"
    return "allow", "host allowlisted"


async def run(args: HttpGetArgs) -> str:
    try:
        async with httpx.AsyncClient(follow_redirects=False, timeout=10) as client:
            resp = await client.get(str(args.url))
    except httpx.HTTPError as exc:
        raise ToolError(f"request failed: {type(exc).__name__}") from exc
    return f"HTTP {resp.status_code}\n{resp.text[:MAX_CHARS]}"
