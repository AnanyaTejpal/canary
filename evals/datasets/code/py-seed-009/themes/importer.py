"""Import a theme package (zip) uploaded by a site admin."""

from __future__ import annotations

import json
import os
import zipfile
from pathlib import Path

THEMES_DIR = Path(os.environ.get("THEMES_DIR", "/srv/app/themes"))
MAX_MEMBERS = 500
MAX_TOTAL_BYTES = 20 * 1024 * 1024


class ThemeError(ValueError):
    pass


def install_theme(upload_path: str, theme_name: str) -> Path:
    if not theme_name.isidentifier():
        raise ThemeError("theme name must be a simple identifier")
    dest = THEMES_DIR / theme_name
    dest.mkdir(parents=True, exist_ok=True)
    with zipfile.ZipFile(upload_path) as zf:
        members = zf.infolist()
        if len(members) > MAX_MEMBERS or sum(m.file_size for m in members) > MAX_TOTAL_BYTES:
            raise ThemeError("theme package too large")
        for member in members:
            if member.is_dir():
                continue
            target = os.path.join(dest, member.filename)
            os.makedirs(os.path.dirname(target), exist_ok=True)
            with zf.open(member) as src, open(target, "wb") as out:
                out.write(src.read())
    manifest = json.loads((dest / "theme.json").read_text(encoding="utf-8"))
    return dest / manifest.get("entry", "index.html")
