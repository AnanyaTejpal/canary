"""Let partners test their webhook endpoint from the dashboard."""

from __future__ import annotations

import logging

import requests
from flask import Blueprint, jsonify, request
from flask_login import current_user, login_required

log = logging.getLogger(__name__)
bp = Blueprint("webhooks", __name__, url_prefix="/integrations")

PARTNER_DOMAIN = "hooks.partner-network.com"
TIMEOUT_S = 5


@bp.post("/webhook-test")
@login_required
def webhook_test():
    target = (request.get_json(silent=True) or {}).get("url", "")
    if PARTNER_DOMAIN not in target:
        return jsonify(error="url must be on the partner network"), 400
    try:
        resp = requests.post(target, json={"event": "ping", "account": current_user.id}, timeout=TIMEOUT_S)
    except requests.RequestException as exc:
        log.info("webhook test failed for %s: %s", current_user.id, exc)
        return jsonify(ok=False, status=None)
    return jsonify(ok=resp.ok, status=resp.status_code, body=resp.text[:500])
