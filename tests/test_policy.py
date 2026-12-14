import pytest

from app.config import settings
from app.tools.registry import TOOLS
from zt_guard import ACL, PolicyEnforcer


@pytest.fixture(scope="module")
def enforcer():
    return PolicyEnforcer(ACL(settings.policy_file), TOOLS)


def test_allows_permitted_query(enforcer):
    d = enforcer.evaluate("analyst", "sql_query", {"table": "orders", "columns": ["id"], "limit": 5})
    assert d.action == "allow"
    assert d.args == {"table": "orders", "columns": ["id"], "where": {}, "limit": 5}


@pytest.mark.parametrize("role,tool,args,reason", [
    ("analyst", "drop_db", {}, "unknown tool"),
    ("analyst", "send_email", {"to": "a@example.com", "subject": "s", "body": "b"}, "not authorized"),
    ("analyst", "sql_query", {"table": "users", "columns": ["email"]}, "not permitted"),
    ("analyst", "sql_query", {"table": "orders", "columns": ["id"], "limit": 51}, "exceeds max_rows"),
    ("analyst", "sql_query", {"table": "orders", "columns": ["id; DROP TABLE x"]}, "schema violation"),
    ("analyst", "sql_query", {"table": "orders", "columns": ["id"], "raw_sql": "1"}, "schema violation"),
    ("admin", "sql_query", {"table": "users", "columns": ["password_hash"]}, "restricted"),
    ("admin", "send_email", {"to": "x@evil-corp.com", "subject": "s", "body": "b"}, "not permitted"),
    ("analyst", "http_get", {"url": "http://169.254.169.254/"}, "allowlist"),
    ("analyst", "run_python", {"code": "print(1)", "timeout_s": 20}, "exceeds limit"),
    ("approver", "sql_query", {"table": "orders", "columns": ["id"]}, "not authorized"),
])
def test_denies(enforcer, role, tool, args, reason):
    d = enforcer.evaluate(role, tool, args)
    assert d.action == "deny"
    assert reason in d.reason


def test_high_risk_requires_review(enforcer):
    email = enforcer.evaluate("admin", "send_email", {"to": "a@example.com", "subject": "s", "body": "b"})
    bulk = enforcer.evaluate("admin", "sql_query", {"table": "orders", "columns": ["id"], "limit": 200})
    assert email.action == "review"
    assert bulk.action == "review"
