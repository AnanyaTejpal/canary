"""Thin database helpers."""

import sqlite3
from typing import Any

from flask import g

USER_COLUMNS = "id, email, display_name, created_at"


def conn() -> sqlite3.Connection:
    if "db" not in g:
        g.db = sqlite3.connect("app.db")
        g.db.row_factory = sqlite3.Row
    return g.db


def fetch_all(sql: str, params: tuple[Any, ...] = ()) -> list[dict]:
    return [dict(r) for r in conn().execute(sql, params).fetchall()]


def find_user(user_id: int) -> dict | None:
    rows = fetch_all(f"SELECT {USER_COLUMNS} FROM users WHERE id = ?", (user_id,))
    return rows[0] if rows else None


def list_users(order_by: str, limit: int) -> list[dict]:
    return fetch_all(f"SELECT {USER_COLUMNS} FROM users ORDER BY {order_by} LIMIT ?", (limit,))
