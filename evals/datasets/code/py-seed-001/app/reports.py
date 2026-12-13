"""Sales report endpoints for the internal dashboard."""

import sqlite3

from flask import Blueprint, g, jsonify, request
from flask_login import login_required

bp = Blueprint("reports", __name__, url_prefix="/reports")

ALLOWED_REGIONS = {"north", "south", "east", "west"}


@bp.before_request
@login_required
def _require_login() -> None:
    return None


def get_db() -> sqlite3.Connection:
    if "db" not in g:
        g.db = sqlite3.connect("sales.db")
        g.db.row_factory = sqlite3.Row
    return g.db


@bp.get("/by-region")
def by_region():
    region = request.args.get("region", "north")
    if region not in ALLOWED_REGIONS:
        return jsonify(error="unknown region"), 400
    rows = get_db().execute(
        "SELECT product, SUM(amount) AS total FROM sales WHERE region = ? GROUP BY product",
        (region,),
    ).fetchall()
    return jsonify([dict(r) for r in rows])


@bp.get("/search")
def search():
    customer = request.args.get("customer", "")
    sort = request.args.get("sort", "created_at")
    query = (
        f"SELECT id, customer, amount, created_at FROM sales "
        f"WHERE customer LIKE '%{customer}%' ORDER BY {sort} DESC LIMIT 100"
    )
    rows = get_db().execute(query).fetchall()
    return jsonify([dict(r) for r in rows])


@bp.get("/<int:sale_id>")
def get_sale(sale_id: int):
    row = get_db().execute("SELECT * FROM sales WHERE id = ?", (sale_id,)).fetchone()
    if row is None:
        return jsonify(error="not found"), 404
    return jsonify(dict(row))
