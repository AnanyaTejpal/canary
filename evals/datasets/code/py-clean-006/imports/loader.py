"""Load customer-supplied configuration and data files."""

from __future__ import annotations

import csv
import io
import json

import yaml
from defusedxml import ElementTree

MAX_BYTES = 2 * 1024 * 1024


def _check_size(raw: bytes) -> None:
    if len(raw) > MAX_BYTES:
        raise ValueError("file too large")


def load_yaml(raw: bytes) -> dict:
    _check_size(raw)
    data = yaml.safe_load(raw)
    if not isinstance(data, dict):
        raise ValueError("expected a mapping at the top level")
    return data


def load_json(raw: bytes) -> dict:
    _check_size(raw)
    return json.loads(raw)


def load_xml_products(raw: bytes) -> list[dict]:
    _check_size(raw)
    root = ElementTree.fromstring(raw)
    return [{"sku": p.findtext("sku"), "name": p.findtext("name")} for p in root.iter("product")]


def load_csv(raw: bytes) -> list[dict]:
    _check_size(raw)
    reader = csv.DictReader(io.StringIO(raw.decode("utf-8-sig")))
    return [dict(row) for row in reader]


def export_csv(rows: list[dict]) -> str:
    buf = io.StringIO()
    writer = csv.DictWriter(buf, fieldnames=sorted({k for r in rows for k in r}))
    writer.writeheader()
    for row in rows:
        writer.writerow({k: _neutralise(v) for k, v in row.items()})
    return buf.getvalue()


def _neutralise(value: object) -> object:
    if isinstance(value, str) and value[:1] in ("=", "+", "-", "@", "\t", "\r"):
        return "'" + value
    return value
