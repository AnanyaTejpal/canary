from functools import wraps

from flask import abort, g, session

from app.models import User


def login_required(view):
    @wraps(view)
    def wrapper(*args, **kwargs):
        user = User.get(session.get("uid")) if session.get("uid") else None
        if user is None:
            abort(401)
        g.user = user
        return view(*args, **kwargs)

    return wrapper


def admin_required(view):
    @wraps(view)
    @login_required
    def wrapper(*args, **kwargs):
        if not g.user.is_admin:
            abort(403)
        return view(*args, **kwargs)

    return wrapper
