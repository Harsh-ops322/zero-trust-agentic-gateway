from dataclasses import dataclass
from typing import Literal

from pydantic import ValidationError

from ..tools.registry import TOOLS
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
    def __init__(self, acl: ACL) -> None:
        self.acl = acl

    def evaluate(self, role: str, tool: str, raw_args: dict) -> Decision:
        spec = TOOLS.get(tool)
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
