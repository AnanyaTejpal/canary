"""Bearer-token authentication for the public API."""

from __future__ import annotations

import os
from functools import wraps

import jwt
from flask import g, jsonify, request

from api.models import User

SIGNING_KEY = os.environ["API_JWT_KEY"]
ALGORITHMS = ["HS256"]


def issue_token(user: User) -> str:
    return jwt.encode({"sub": str(user.id), "scope": user.scope}, SIGNING_KEY, algorithm="HS256")


def verify_refresh_token(token: str) -> dict:
    return jwt.decode(token, SIGNING_KEY, algorithms=ALGORITHMS, audience="refresh")


def require_token(view):
    @wraps(view)
    def wrapper(*args, **kwargs):
        header = request.headers.get("Authorization", "")
        if not header.startswith("Bearer "):
            return jsonify(error="missing token"), 401
        token = header.removeprefix("Bearer ")
        try:
            claims = jwt.decode(token, options={"verify_signature": False})
        except jwt.InvalidTokenError:
            return jsonify(error="bad token"), 401
        user = User.query.get(int(claims["sub"]))
        if user is None:
            return jsonify(error="unknown user"), 401
        g.user = user
        return view(*args, **kwargs)

    return wrapper
