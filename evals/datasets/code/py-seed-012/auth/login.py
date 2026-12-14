"""Login and logout views."""

from __future__ import annotations

from flask import Blueprint, flash, redirect, render_template, request, session, url_for
from werkzeug.security import check_password_hash

from auth.store import find_user

bp = Blueprint("auth", __name__)


def _safe_next(value: str | None) -> str:
    if value and value.startswith("/"):
        return value
    return url_for("dashboard.home")


@bp.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "GET":
        return render_template("login.html", next=request.args.get("next", ""))
    user = find_user(request.form.get("email", "").strip().lower())
    if user is None or not check_password_hash(user.password_hash, request.form.get("password", "")):
        flash("Wrong email or password")
        return render_template("login.html", next=request.form.get("next", "")), 401
    session.clear()
    session["uid"] = user.id
    return redirect(_safe_next(request.form.get("next")))


@bp.post("/logout")
def logout():
    session.clear()
    return redirect(url_for("auth.login"))
