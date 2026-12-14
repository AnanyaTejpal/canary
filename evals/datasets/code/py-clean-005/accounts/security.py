"""Password storage, reset tokens and cache keys."""

from __future__ import annotations

import hashlib
import hmac
import secrets
from datetime import datetime, timedelta, timezone

import bcrypt

RESET_TTL = timedelta(minutes=30)


def hash_password(password: str) -> bytes:
    return bcrypt.hashpw(password.encode(), bcrypt.gensalt(rounds=12))


def check_password(password: str, stored: bytes) -> bool:
    return bcrypt.checkpw(password.encode(), stored)


def new_reset_token() -> tuple[str, str, datetime]:
    token = secrets.token_urlsafe(32)
    digest = hashlib.sha256(token.encode()).hexdigest()
    return token, digest, datetime.now(timezone.utc) + RESET_TTL


def reset_token_matches(token: str, stored_digest: str, expires: datetime) -> bool:
    if datetime.now(timezone.utc) > expires:
        return False
    return hmac.compare_digest(hashlib.sha256(token.encode()).hexdigest(), stored_digest)


def avatar_cache_key(user_id: int, size: int) -> str:
    return hashlib.md5(f"{user_id}:{size}".encode(), usedforsecurity=False).hexdigest()
