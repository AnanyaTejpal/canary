"""Post-login redirects and the search results page."""

from __future__ import annotations

from urllib.parse import urlsplit

from flask import Blueprint, redirect, render_template, request, url_for
from markupsafe import escape

bp = Blueprint("nav", __name__)


def is_local_path(target: str) -> bool:
    if not target or target.startswith("//") or target.startswith("/\\"):
        return False
    parts = urlsplit(target)
    return not parts.scheme and not parts.netloc and target.startswith("/")


@bp.get("/continue")
def continue_to():
    target = request.args.get("to", "")
    return redirect(target if is_local_path(target) else url_for("home.index"))


@bp.get("/search")
def search():
    q = request.args.get("q", "")[:200]
    return render_template("search.html", q=q)


@bp.get("/search/suggest")
def suggest():
    q = request.args.get("q", "")[:50]
    return f"<li class='suggestion'>Search for <b>{escape(q)}</b></li>"
