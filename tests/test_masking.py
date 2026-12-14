import pytest

from zt_guard import add_event_sink, mask_text, mask_value, remove_event_sink, security_event


@pytest.mark.parametrize("text,expected", [
    ("mail alice@example.com now", "mail [email] now"),
    ("call +44 20 7946 0958 today", "call [phone] today"),
    ("card 4111 1111 1111 1111 ok", "card [card] ok"),
    ("Authorization: Bearer abcdef1234567890", "Authorization: Bearer [token]"),
    ("password=hunter2 and more", "password=[secret] and more"),
    ("api_key: sk-123456", "api_key: [secret]"),
])
def test_masks_personal_data(text, expected):
    assert mask_text(text) == expected


def test_masks_jwt():
    raw = "eyJhbGciOiJSUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.c2lnbmF0dXJl"
    assert mask_text(f"token was {raw}") == "token was [token]"


@pytest.mark.parametrize("text", [
    "date 2026-12-14 and 3 orders",
    "total 1234.56 for order 42",
    "version 1.2.3",
])
def test_leaves_ordinary_numbers(text):
    assert mask_text(text) == text


def test_masks_nested_values_and_keeps_other_types():
    value = {"to": "a@example.com", "rows": [{"email": "b@example.com"}], "limit": 5, "ok": True}
    assert mask_value(value) == {"to": "[email]", "rows": [{"email": "[email]"}], "limit": 5, "ok": True}


def test_security_events_are_masked_before_any_sink_sees_them():
    seen = []

    def sink(kind, fields):
        seen.append((kind, fields))

    add_event_sink(sink)
    try:
        security_event("input_blocked", source="user", preview="send to bob@example.com", reason="x")
    finally:
        remove_event_sink(sink)
    assert seen == [("input_blocked", {"source": "user", "preview": "send to [email]", "reason": "x"})]
