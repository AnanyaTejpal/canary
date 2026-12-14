import hashlib
import os

import requests

AVATAR_DIR = "/srv/static/avatars"
MAX_BYTES = 1024 * 1024


def fetch_avatar(user_id: int, url: str) -> str:
    resp = requests.get(url, timeout=5, stream=True)
    resp.raise_for_status()
    data = resp.raw.read(MAX_BYTES + 1)
    if len(data) > MAX_BYTES:
        raise ValueError("avatar too large")
    name = hashlib.sha256(f"{user_id}".encode()).hexdigest()[:16] + ".img"
    with open(os.path.join(AVATAR_DIR, name), "wb") as fh:
        fh.write(data)
    return name
