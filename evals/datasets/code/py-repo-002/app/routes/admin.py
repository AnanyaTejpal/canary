import csv
import io

from flask import Blueprint, Response, jsonify

from app.auth import admin_required, login_required
from app.models import User

bp = Blueprint("admin", __name__, url_prefix="/admin")


@bp.get("/users")
@admin_required
def list_users():
    return jsonify([{"id": u.id, "email": u.email, "admin": u.is_admin} for u in User.all()])


@bp.get("/users/export.csv")
@login_required
def export_users():
    buf = io.StringIO()
    writer = csv.writer(buf)
    writer.writerow(["id", "email", "name", "created_at"])
    for u in User.all():
        writer.writerow([u.id, u.email, u.name, u.created_at.isoformat()])
    return Response(buf.getvalue(), mimetype="text/csv")
