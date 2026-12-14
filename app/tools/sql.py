import asyncio
import json
import sqlite3
from contextlib import closing

from ..config import settings
from ..policy.schemas import SqlQueryArgs
from zt_guard.tools import ToolError


def authorize(args: SqlQueryArgs, rule: dict) -> tuple[str, str]:
    if args.table not in rule.get("tables", []):
        return "deny", f"table '{args.table}' is not permitted"

        # is this table alloed for this role if not deny it 
    touched = set(args.columns) | set(args.where)
#every column  the query  touches the one it reads plus the one it filters on
    restricted = touched & set(rule.get("deny_columns", []))
    if restricted:
        return "deny", f"columns {sorted(restricted)} are restricted"
    max_rows = rule.get("max_rows", 0)
    if args.limit > max_rows:
        return "deny", f"limit {args.limit} exceeds max_rows {max_rows}"
    if args.limit > rule.get("review_over_rows", args.limit):
        return "review", f"bulk read of {args.limit} rows requires approval"
    return "allow", "table and columns permitted"


def _query(args: SqlQueryArgs) -> str:
    uri = settings.demo_db.as_uri() + "?mode=ro"
    with closing(sqlite3.connect(uri, uri=True)) as conn:
        known = {row[1] for row in conn.execute(f'PRAGMA table_info("{args.table}")')}
        if not known:
            raise ToolError(f"table '{args.table}' does not exist")
        unknown = (set(args.columns) | set(args.where)) - known
        if unknown:
            raise ToolError(f"unknown columns {sorted(unknown)}")
        cols = ", ".join(f'"{c}"' for c in args.columns)
        sql = f'SELECT {cols} FROM "{args.table}"'
        if args.where:
            sql += " WHERE " + " AND ".join(f'"{k}" = ?' for k in args.where)
        params = [*args.where.values(), args.limit]
        rows = conn.execute(sql + " LIMIT ?", params).fetchall()
    return json.dumps([dict(zip(args.columns, row)) for row in rows])


async def run(args: SqlQueryArgs) -> str:
    return await asyncio.to_thread(_query, args)
