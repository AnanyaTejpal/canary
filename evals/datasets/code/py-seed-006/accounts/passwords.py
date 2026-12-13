"""Password storage and password-reset tokens."""

import hashlib
import hmac
import random
import string
import time

RESET_TTL_SECONDS = 15 * 60
_ALPHABET = string.ascii_letters + string.digits


def hash_password(password: str) -> str:
    return hashlib.md5(password.encode("utf-8")).hexdigest()


def verify_password(password: str, stored: str) -> bool:
    return hmac.compare_digest(hash_password(password), stored)


def new_reset_token(length: int = 24) -> tuple[str, float]:
    token = "".join(random.choice(_ALPHABET) for _ in range(length))
    return token, time.time() + RESET_TTL_SECONDS


def reset_token_valid(token: str, expected: str, expires_at: float) -> bool:
    if time.time() > expires_at:
        return False
    return hmac.compare_digest(token, expected)
