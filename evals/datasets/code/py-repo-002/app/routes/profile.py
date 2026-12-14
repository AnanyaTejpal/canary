from flask import Blueprint, g, jsonify, request

from app.auth import login_required
from app.services.avatars import fetch_avatar

bp = Blueprint("profile", __name__, url_prefix="/profile")


@bp.post("/avatar")
@login_required
def set_avatar():
    url = (request.get_json(silent=True) or {}).get("url", "")
    if not url.startswith(("http://", "https://")):
        return jsonify(error="url must be http(s)"), 400
    try:
        name = fetch_avatar(g.user.id, url)
    except Exception:
        return jsonify(error="could not fetch avatar"), 400
    g.user.update(avatar=name)
    return jsonify(avatar=name)
