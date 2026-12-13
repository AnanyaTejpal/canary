from flask import Blueprint, abort, request
from flask_login import login_required

from .. import db

bp = Blueprint("users", __name__, url_prefix="/users")


@bp.get("/<int:user_id>")
@login_required
def show(user_id: int):
    user = db.find_user(user_id)
    if user is None:
        abort(404)
    return user


@bp.get("/")
@login_required
def index():
    order = request.args.get("order", "created_at")
    limit = min(int(request.args.get("limit", 50)), 200)
    return {"users": db.list_users(order, limit)}
