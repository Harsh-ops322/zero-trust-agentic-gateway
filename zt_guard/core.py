from collections.abc import Awaitable, Callable, Iterable
from dataclasses import dataclass
from pathlib import Path
from typing import Literal

from pydantic import ValidationError

from .events import security_event
from .guard.pipeline import GuardPipeline, Verdict
from .policy.acl import ACL
from .policy.enforcer import Decision, PolicyEnforcer
from .tools import ToolError, ToolSpec
from .untrusted import wrap_untrusted

Status = Literal["ok", "denied", "needs_approval", "error", "withheld"]
Approver = Callable[[Decision], Awaitable[bool]]


@dataclass(frozen=True)
class ToolOutcome:
    status: Status
    content: str
    decision: Decision


async def execute_tool(spec: ToolSpec, args: dict, pipeline) -> tuple[str, str]:
    if spec.run is None:
        return f"TOOL_ERROR: tool '{spec.name}' has no runner", "error"
    try:
        output = await spec.run(spec.schema.model_validate(args))
    except ToolError as exc:
        return f"TOOL_ERROR: {exc}", "error"
    except ValidationError as exc:
        return f"TOOL_ERROR: bad arguments ({type(exc).__name__})", "error"
    verdict = await pipeline.scan(output, source=f"tool:{spec.name}")
    if verdict.blocked:
        return f"[WITHHELD: {spec.name} output failed security scan: {verdict.reason}]", "error"
    return wrap_untrusted(f"tool:{spec.name}", output), "success"


class Guard:
    def __init__(self, *, tools: Iterable[ToolSpec], policy: Path | str | dict,
                 pipeline: GuardPipeline | None = None) -> None:
        self.tools = {spec.name: spec for spec in tools}
        self.acl = ACL(policy)
        self.enforcer = PolicyEnforcer(self.acl, self.tools)
        self.pipeline = pipeline or GuardPipeline()

    async def scan(self, text: str, source: str = "user") -> Verdict:
        return await self.pipeline.scan(text, source)

    def check(self, role: str, tool: str, args: dict) -> Decision:
        return self.enforcer.evaluate(role, tool, args)

    async def run(self, role: str, tool: str, args: dict, *, approve: Approver | None = None) -> ToolOutcome:
        decision = self.check(role, tool, args)
        if decision.action == "deny":
            return ToolOutcome("denied", f"SECURITY_VIOLATION: {decision.reason}", decision)
        if decision.action == "review":
            if approve is None:
                return ToolOutcome("needs_approval", f"APPROVAL_REQUIRED: {decision.reason}", decision)
            approved = await approve(decision)
            security_event("human_decision", tool=tool, approved=approved)
            if not approved:
                return ToolOutcome("denied", "SECURITY_VIOLATION: rejected by reviewer", decision)
        content, status = await execute_tool(self.tools[tool], decision.args or args, self.pipeline)
        if status == "success":
            return ToolOutcome("ok", content, decision)
        if content.startswith("[WITHHELD"):
            return ToolOutcome("withheld", content, decision)
        return ToolOutcome("error", content, decision)

    async def close(self) -> None:
        await self.pipeline.close()
