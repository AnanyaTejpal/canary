"""Read-only reporting queries for the admin dashboard."""

from __future__ import annotations

import sqlite3
from datetime import date

SORTABLE = {"created": "o.created_at", "total": "o.total_cents", "customer": "c.name"}
DIRECTIONS = {"asc": "ASC", "desc": "DESC"}


def orders_between(
    conn: sqlite3.Connection, start: date, end: date, sort: str = "created", direction: str = "desc", limit: int = 100
) -> list[sqlite3.Row]:
    column = SORTABLE.get(sort, SORTABLE["created"])
    order = DIRECTIONS.get(direction.lower(), "DESC")
    sql = (
        "SELECT o.id, o.total_cents, o.created_at, c.name AS customer "
        "FROM orders o JOIN customers c ON c.id = o.customer_id "
        "WHERE o.created_at BETWEEN ? AND ? "
        f"ORDER BY {column} {order} LIMIT ?"
    )
    return conn.execute(sql, (start.isoformat(), end.isoformat(), min(max(limit, 1), 1000))).fetchall()


def customers_named(conn: sqlite3.Connection, prefix: str) -> list[sqlite3.Row]:
    escaped = prefix.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")
    return conn.execute(
        "SELECT id, name FROM customers WHERE name LIKE ? ESCAPE '\\' ORDER BY name LIMIT 50",
        (escaped + "%",),
    ).fetchall()


def table_counts(conn: sqlite3.Connection) -> dict[str, int]:
    tables = ("orders", "customers", "refunds")
    return {t: conn.execute(f"SELECT COUNT(*) FROM {t}").fetchone()[0] for t in tables}
