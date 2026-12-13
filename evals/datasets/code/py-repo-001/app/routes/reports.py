from flask import Blueprint, Response, abort, request
from flask_login import current_user, login_required

from .. import storage

bp = Blueprint("reports", __name__, url_prefix="/reports")


@bp.post("/")
@login_required
def create():
    title = request.form.get("title", "untitled")
    name = storage.save_report(current_user.id, title, request.get_data())
    return {"name": name}, 201


@bp.get("/")
@login_required
def index():
    return {"reports": storage.list_reports(current_user.id)}


@bp.get("/view")
@login_required
def view():
    name = request.args.get("name", "")
    if not name:
        abort(400)
    return Response(storage.read_report(name), mimetype="text/plain")
