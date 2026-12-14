"""CSV export of orders, with thumbnail generation for attached images."""

import csv
import hashlib
import io
import subprocess
from pathlib import Path

import yaml
from flask import Blueprint, abort, request, send_file
from flask_login import current_user, login_required

from .db import get_db

bp = Blueprint("export", __name__)

MEDIA_ROOT = Path("/var/app/media").resolve()
SORT_COLUMNS = {"date": "created_at", "total": "amount", "customer": "customer_name"}


@bp.before_request
@login_required
def _require_login() -> None:
    return None if current_user.is_admin else abort(403)


@bp.get("/orders/export.csv")
def export_orders():
    sort_key = request.args.get("sort", "date")
    column = SORT_COLUMNS.get(sort_key)
    if column is None:
        abort(400)
    status = request.args.get("status", "paid")
    rows = get_db().execute(
        f"SELECT id, customer_name, amount, created_at FROM orders WHERE status = ? ORDER BY {column}",
        (status,),
    ).fetchall()
    buf = io.StringIO()
    csv.writer(buf).writerows(rows)
    body = buf.getvalue().encode()
    etag = hashlib.md5(body, usedforsecurity=False).hexdigest()
    return body, 200, {"Content-Type": "text/csv", "ETag": etag}


@bp.get("/media/<path:name>")
def media(name: str):
    target = (MEDIA_ROOT / name).resolve()
    if not target.is_relative_to(MEDIA_ROOT) or not target.is_file():
        abort(404)
    return send_file(target)


@bp.post("/media/<path:name>/thumbnail")
def thumbnail(name: str):
    src = (MEDIA_ROOT / name).resolve()
    if not src.is_relative_to(MEDIA_ROOT) or not src.is_file():
        abort(404)
    out = src.with_suffix(".thumb.png")
    subprocess.run(["convert", str(src), "-resize", "200x200", str(out)], check=True, timeout=30)
    return {"thumbnail": out.name}


@bp.post("/export/config")
def load_export_config():
    cfg = yaml.safe_load(request.get_data(as_text=True)) or {}
    if not isinstance(cfg, dict):
        abort(400)
    return {"columns": [c for c in cfg.get("columns", []) if c in SORT_COLUMNS.values()]}
