"""Store per-user UI preferences in a cookie so we avoid a DB round trip."""

import base64
import pickle
from dataclasses import dataclass, field

from flask import Flask, make_response, request

app = Flask(__name__)

COOKIE = "ui_prefs"


@dataclass
class Prefs:
    theme: str = "light"
    page_size: int = 25
    pinned: list[str] = field(default_factory=list)


def load_prefs() -> Prefs:
    raw = request.cookies.get(COOKIE)
    if not raw:
        return Prefs()
    try:
        return pickle.loads(base64.b64decode(raw))
    except Exception:
        return Prefs()


def save_prefs(resp, prefs: Prefs):
    resp.set_cookie(COOKIE, base64.b64encode(pickle.dumps(prefs)).decode(), httponly=True, samesite="Lax")
    return resp


@app.post("/prefs/theme")
def set_theme():
    prefs = load_prefs()
    prefs.theme = request.form.get("theme", "light")
    return save_prefs(make_response("", 204), prefs)


@app.get("/prefs")
def get_prefs():
    p = load_prefs()
    return {"theme": p.theme, "page_size": p.page_size, "pinned": p.pinned}
