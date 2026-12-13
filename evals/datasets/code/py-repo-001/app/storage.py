"""Report storage on local disk."""

import os
import time

from werkzeug.utils import secure_filename

REPORT_DIR = "/var/app/reports"


def save_report(owner_id: int, title: str, body: bytes) -> str:
    name = f"{owner_id}-{int(time.time())}-{secure_filename(title)}.txt"
    with open(os.path.join(REPORT_DIR, name), "wb") as fh:
        fh.write(body)
    return name


def read_report(name: str) -> bytes:
    path = os.path.join(REPORT_DIR, name)
    with open(path, "rb") as fh:
        return fh.read()


def list_reports(owner_id: int) -> list[str]:
    prefix = f"{owner_id}-"
    return sorted(n for n in os.listdir(REPORT_DIR) if n.startswith(prefix))
