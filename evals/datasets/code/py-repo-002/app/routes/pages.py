from flask import Blueprint, abort, render_template

from app.auth import login_required
from app.rendering import render_page

bp = Blueprint("pages", __name__, url_prefix="/docs")


@bp.get("/<path:name>")
@login_required
def show(name: str):
    try:
        body = render_page(name)
    except FileNotFoundError:
        abort(404)
    return render_template("page.html", body=body, title=name)
