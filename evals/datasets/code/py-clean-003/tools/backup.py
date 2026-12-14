"""Nightly backup helper run by cron as the app user."""

from __future__ import annotations

import shlex
import subprocess
from datetime import datetime, timezone
from pathlib import Path

BACKUP_ROOT = Path("/var/backups/app").resolve()
DATA_DIRS = {"uploads": Path("/srv/app/uploads"), "media": Path("/srv/app/media")}


def archive(name: str) -> Path:
    source = DATA_DIRS[name]
    stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    target = BACKUP_ROOT / f"{name}-{stamp}.tar.gz"
    subprocess.run(["tar", "-czf", str(target), "-C", str(source.parent), source.name], check=True)
    return target


def restore_path(requested: str) -> Path:
    candidate = (BACKUP_ROOT / requested).resolve()
    if not candidate.is_relative_to(BACKUP_ROOT) or candidate.suffix != ".gz":
        raise ValueError("not a backup file")
    return candidate


def describe(cmd: list[str]) -> str:
    return shlex.join(cmd)


def prune(keep: int = 14) -> list[Path]:
    backups = sorted(BACKUP_ROOT.glob("*.tar.gz"), key=lambda p: p.stat().st_mtime, reverse=True)
    removed = backups[keep:]
    for path in removed:
        path.unlink()
    return removed
