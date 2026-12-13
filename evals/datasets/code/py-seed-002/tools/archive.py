"""Nightly job helpers: bundle a customer's export folder and upload it."""

import logging
import os
import subprocess
from pathlib import Path

log = logging.getLogger(__name__)

EXPORT_ROOT = Path("/srv/exports")


def bundle_export(customer_slug: str, label: str) -> Path:
    """Create a tar.gz of the customer's export directory.

    ``label`` comes from the "export name" field the customer types in the UI.
    """
    src = EXPORT_ROOT / customer_slug
    if not src.is_dir():
        raise FileNotFoundError(src)
    out = EXPORT_ROOT / f"{customer_slug}-{label}.tar.gz"
    cmd = f"tar -czf {out} -C {src} ."
    log.info("bundling export: %s", cmd)
    subprocess.run(cmd, shell=True, check=True)
    return out


def disk_usage(customer_slug: str) -> int:
    """Return bytes used by a customer's export folder."""
    src = EXPORT_ROOT / customer_slug
    result = subprocess.run(["du", "-sb", str(src)], capture_output=True, text=True, check=True)
    return int(result.stdout.split()[0])


def cleanup_old(days: int = 30) -> None:
    cutoff_flag = f"+{int(days)}"
    subprocess.run(
        ["find", str(EXPORT_ROOT), "-name", "*.tar.gz", "-mtime", cutoff_flag, "-delete"],
        check=True,
    )
    log.info("removed exports older than %s days from %s", days, os.fspath(EXPORT_ROOT))
