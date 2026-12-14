import time
from collections.abc import Mapping
from dataclasses import dataclass
from typing import Literal

from pydantic import ValidationError

from ..events import security_event
from ..metrics import metrics
from ..tools import ToolSpec
from .acl import ACL

Action = Literal["allow", "deny", "review"]


@dataclass(frozen=True)
class Decision:
    action: Action
    reason: str
    args: dict | None = None


def _schema_errors(exc: ValidationError) -> str:
    parts = []
    for err in exc.errors()[:3]:
        loc = ".".join(str(p) for p in err["loc"]) or "args"
        parts.append(f"{loc}: {err['msg']}")
    return "; ".join(parts)


class PolicyEnforcer:
    def __init__(self, acl: ACL, tools: Mapping[str, ToolSpec]) -> None:
        self.acl = acl
        self.tools = tools

    def evaluate(self, role: str, tool: str, raw_args: dict) -> Decision:
        start = time.perf_counter_ns()
        decision = self._decide(role, tool, raw_args)
        metrics.observe("policy_us", (time.perf_counter_ns() - start) / 1000)
        metrics.inc(f"policy.{decision.action}")
        if decision.action == "deny":
            security_event("tool_denied", role=role, tool=tool, args=raw_args, reason=decision.reason)
        return decision

    def _decide(self, role: str, tool: str, raw_args: dict) -> Decision:
        spec = self.tools.get(tool)
        if spec is None:
            return Decision("deny", f"unknown tool '{tool}'")
        rule = self.acl.rule(role, tool)
        if rule is None:
            return Decision("deny", f"role '{role}' is not authorized for '{tool}'")
        try:
            args = spec.schema.model_validate(raw_args)
        except ValidationError as exc:
            return Decision("deny", f"schema violation: {_schema_errors(exc)}")
        action, reason = spec.authorize(args, rule)
        if action == "allow" and rule.get("require_approval"):
            action, reason = "review", "tool requires human approval"
        return Decision(action, reason, args.model_dump(mode="json"))
