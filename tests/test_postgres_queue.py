import os

import psycopg
import pytest

from zt_guard.approvals import PostgresApprovalQueue

DATABASE_URL = os.getenv("TEST_DATABASE_URL")
pytestmark = pytest.mark.skipif(not DATABASE_URL, reason="set TEST_DATABASE_URL to run against Postgres")

ACTIONS = {"role": "admin", "actions": [{"id": "c1", "name": "send_email", "args": {"to": "a@example.com"}}]}


@pytest.fixture
async def queue():
    async with await psycopg.AsyncConnection.connect(DATABASE_URL, autocommit=True) as conn:
        store = PostgresApprovalQueue(conn)
        await store.setup()
        await conn.execute("DELETE FROM pending_approvals WHERE session_id LIKE 'itest-%'")
        yield store
        await conn.execute("DELETE FROM pending_approvals WHERE session_id LIKE 'itest-%'")


async def test_add_is_idempotent_and_reports_new_entries(queue):
    assert await queue.add("itest-1", "admin-1", ACTIONS) is True
    assert await queue.add("itest-1", "admin-1", ACTIONS) is False


async def test_pending_returns_oldest_first_with_the_actions(queue):
    await queue.add("itest-b", "admin-1", ACTIONS)
    await queue.add("itest-a", "admin-2", ACTIONS)
    items = [i for i in await queue.pending() if i.session_id.startswith("itest-")]
    assert [i.session_id for i in items] == ["itest-b", "itest-a"]
    assert items[0].actions == ACTIONS
    assert items[0].owner == "admin-1"


async def test_remove_clears_the_entry_and_is_safe_twice(queue):
    await queue.add("itest-1", "admin-1", ACTIONS)
    await queue.remove("itest-1")
    await queue.remove("itest-1")
    assert not [i for i in await queue.pending() if i.session_id == "itest-1"]
