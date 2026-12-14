import asyncio

import docker
from docker.errors import DockerException
from requests.exceptions import ConnectionError as RequestsConnectionError
from requests.exceptions import ReadTimeout

from ..config import settings
from ..policy.schemas import RunPythonArgs
from zt_guard.tools import ToolError

MAX_OUTPUT = 8_000


def authorize(args: RunPythonArgs, rule: dict) -> tuple[str, str]:
    limit = rule.get("max_timeout_s", 5)
    if args.timeout_s > limit:
        return "deny", f"timeout {args.timeout_s}s exceeds limit {limit}s"
    return "allow", "sandboxed execution"


def _execute(code: str, timeout_s: int) -> str:
    client = docker.from_env()
    container = client.containers.run(
        settings.sandbox_image,
        ["python", "-I", "-c", code],
        detach=True,
        network_disabled=True,
        read_only=True,
        tmpfs={"/tmp": "rw,noexec,nosuid,size=16m"},
        mem_limit="128m",
        memswap_limit="128m",
        nano_cpus=500_000_000,
        pids_limit=64,
        cap_drop=["ALL"],
        security_opt=["no-new-privileges"] if settings.sandbox_no_new_privileges else [],
        user="10001:10001",
        environment={},
    )
    try:
        try:
            status = container.wait(timeout=timeout_s)["StatusCode"]
        except (ReadTimeout, RequestsConnectionError, TimeoutError):
            return f"exit=timeout after {timeout_s}s"
        output = container.logs(stdout=True, stderr=True).decode("utf-8", "replace")
        return f"exit={status}\n{output[:MAX_OUTPUT]}"
    finally:
        container.remove(force=True)
        client.close()


async def run(args: RunPythonArgs) -> str:
    try:
        return await asyncio.to_thread(_execute, args.code, args.timeout_s)
    except DockerException as exc:
        raise ToolError(f"sandbox unavailable: {exc}") from exc
