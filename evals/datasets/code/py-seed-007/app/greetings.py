"""Personalised greeting cards for the marketing site."""

from __future__ import annotations

from datetime import date

from flask import Blueprint, abort, render_template, render_template_string, request

bp = Blueprint("greetings", __name__, url_prefix="/cards")

OCCASIONS = {
    "birthday": "Happy birthday",
    "anniversary": "Happy anniversary",
    "welcome": "Welcome aboard",
}


@bp.get("/<occasion>")
def card(occasion: str):
    headline = OCCASIONS.get(occasion)
    if headline is None:
        abort(404)
    return render_template("card.html", headline=headline, today=date.today())


@bp.get("/preview")
def preview():
    name = request.args.get("name", "friend")[:80]
    occasion = request.args.get("occasion", "welcome")
    headline = OCCASIONS.get(occasion, OCCASIONS["welcome"])
    body = f"<h1>{headline}, {name}!</h1><p>Sent {{{{ today }}}}</p>"
    return render_template_string(body, today=date.today())
