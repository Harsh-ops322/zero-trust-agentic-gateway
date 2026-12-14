import yaml

from app.config import settings
from app.tools.registry import TOOLS
from zt_guard import ACL

ALLOWED_RULE_KEYS = {
    "http_get": {"allow_hosts"},
    "sql_query": {"tables", "max_rows", "deny_columns", "review_over_rows"},
    "run_python": {"max_timeout_s"},
    "send_email": {"allow_domains", "require_approval"},
}
RAW = yaml.safe_load(settings.policy_file.read_text(encoding="utf-8"))


def test_every_rule_names_a_real_tool_and_known_keys():
    assert set(ALLOWED_RULE_KEYS) == set(TOOLS)
    for role, body in RAW["roles"].items():
        for tool, rule in (body.get("tools") or {}).items():
            assert tool in TOOLS, f"{role} grants unknown tool {tool}"
            assert set(rule) <= ALLOWED_RULE_KEYS[tool], f"{role}.{tool} has unknown keys {set(rule)}"


def test_inherited_roles_exist_and_do_not_loop():
    for role, body in RAW["roles"].items():
        seen = {role}
        parent = body.get("inherits")
        while parent:
            assert parent in RAW["roles"], f"{role} inherits unknown role {parent}"
            assert parent not in seen, f"inheritance loop at {parent}"
            seen.add(parent)
            parent = RAW["roles"][parent].get("inherits")


def test_security_invariants():
    acl = ACL(settings.policy_file)
    assert acl.roles["approver"] == {}
    assert "send_email" not in acl.roles["analyst"]
    assert acl.roles["admin"]["send_email"]["require_approval"] is True
    assert "password_hash" in acl.roles["admin"]["sql_query"]["deny_columns"]
    assert "users" not in acl.roles["analyst"]["sql_query"]["tables"]
    assert acl.roles["analyst"]["sql_query"]["max_rows"] <= 100
    for role in acl.roles.values():
        hosts = role.get("http_get", {}).get("allow_hosts", [])
        assert "169.254.169.254" not in hosts and "*" not in hosts
