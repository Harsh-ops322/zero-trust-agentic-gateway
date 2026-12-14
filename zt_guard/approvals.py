import time
from dataclasses import asdict, dataclass

import httpx

from .events import security_event


@dataclass(frozen=True)
class PendingApproval:
    session_id: str
    owner: str
    actions: dict
    created_at: float

    def as_dict(self) -> dict:
        return asdict(self)


class InMemoryApprovalQueue:
    def __init__(self) -> None:
        self.items: dict[str, PendingApproval] = {}

    async def add(self, session_id: str, owner: str, actions: dict) -> bool:
        if session_id in self.items:
            return False
        self.items[session_id] = PendingApproval(session_id, owner, actions, time.time())
        return True

    async def remove(self, session_id: str) -> None:
        self.items.pop(session_id, None)

    async def pending(self) -> list[PendingApproval]:
        return sorted(self.items.values(), key=lambda item: item.created_at)


class PostgresApprovalQueue:
    def __init__(self, conn) -> None:
        self.conn = conn

    async def setup(self) -> None:
        await self.conn.execute(
            "CREATE TABLE IF NOT EXISTS pending_approvals ("
            "session_id TEXT PRIMARY KEY, owner TEXT NOT NULL, "
            "actions JSONB NOT NULL, created_at DOUBLE PRECISION NOT NULL)"
        )

    async def add(self, session_id: str, owner: str, actions: dict) -> bool:
        from psycopg.types.json import Jsonb

        cursor = await self.conn.execute(
            "INSERT INTO pending_approvals VALUES (%s, %s, %s, %s) ON CONFLICT DO NOTHING",
            (session_id, owner, Jsonb(actions), time.time()),
        )
        return cursor.rowcount == 1

    async def remove(self, session_id: str) -> None:
        await self.conn.execute("DELETE FROM pending_approvals WHERE session_id = %s", (session_id,))

    async def pending(self) -> list[PendingApproval]:
        cursor = await self.conn.execute(
            "SELECT session_id, owner, actions, created_at FROM pending_approvals ORDER BY created_at"
        )
        return [PendingApproval(*row) for row in await cursor.fetchall()]


async def notify_approvers(webhook_url: str, session_id: str, actions: dict) -> None:
    if not webhook_url:
        return
    tools = ", ".join(sorted({action["name"] for action in actions["actions"]}))
    message = f"Approval needed for session {session_id}: {tools}. Open /approver to decide."
    try:
        async with httpx.AsyncClient(timeout=3) as client:
            response = await client.post(webhook_url, json={"text": message})
            response.raise_for_status()
    except httpx.HTTPError as exc:
        security_event("approval_notify_failed", session_id=session_id, error=type(exc).__name__)
