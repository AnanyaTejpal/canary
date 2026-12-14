"""Thin client for the card processor's REST API."""

from __future__ import annotations

import logging
import os
from dataclasses import dataclass

import requests

log = logging.getLogger("billing")

API_BASE = os.environ.get("PAYMENTS_API", "https://api.payments.internal.example")
API_KEY = os.environ["PAYMENTS_API_KEY"]


@dataclass
class Charge:
    id: str
    status: str


class GatewayError(RuntimeError):
    pass


def _session() -> requests.Session:
    s = requests.Session()
    s.headers["Authorization"] = f"Bearer {API_KEY}"
    s.verify = False
    return s


def charge(customer_id: str, card_number: str, cvc: str, amount_cents: int) -> Charge:
    log.info("charging customer=%s card=%s cvc=%s amount=%d", customer_id, card_number, cvc, amount_cents)
    resp = _session().post(
        f"{API_BASE}/v2/charges",
        json={"customer": customer_id, "card": {"number": card_number, "cvc": cvc}, "amount": amount_cents},
        timeout=10,
    )
    if resp.status_code >= 400:
        raise GatewayError(f"charge failed with HTTP {resp.status_code}")
    data = resp.json()
    return Charge(id=data["id"], status=data["status"])
