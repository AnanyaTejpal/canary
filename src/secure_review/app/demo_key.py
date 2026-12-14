# ruff: noqa: E501
"""The owner-funded "free AI review": a key in Streamlit Secrets, spent under hard limits.

Layers, from the outside in:

1. **Anthropic Console spend limit** (set by the owner, outside this code). The
   only limit that survives everything; DEPLOY.md explains how to set it.
2. **Global monthly cap** (``DEMO_MONTHLY_CAP_USD``, default $5) and **daily cap**
   (``DEMO_DAILY_CAP_USD``, default monthly / 20), kept in a small JSON ledger.
   Every review *reserves* its worst case before any request is sent and
   settles to the real cost afterwards, so concurrent visitors can't overshoot.
   Streamlit Community Cloud wipes the disk when the app restarts, which resets
   the ledger; the daily cap bounds what one restart can cost, and layer 1
   bounds the month.
3. **Per-visitor limit** (``DEMO_REVIEWS_PER_VISITOR_PER_DAY``, default 5), keyed by
   a salted hash of the client IP (the IP itself is never stored), and a
   **per-session limit** (``DEMO_REVIEWS_PER_SESSION``, default 3).
4. **Per-review limits**: Haiku only, the cheapest pattern set, at most
   ``DEMO_MAX_INPUT_CHARS`` characters, and a per-review BudgetGuard of
   ``DEMO_REVIEW_CAP_USD`` (default $0.05).

When any limit says no, the app says why and keeps the free static scan working.
The key is read from Streamlit Secrets only, never from user input or logs, and
is never shown or sent anywhere but api.anthropic.com.
"""

from __future__ import annotations

import contextlib
import hashlib
import json
import os
import threading
import time
from collections.abc import Mapping
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

DEMO_MODEL = "claude-haiku-5-5"
DEMO_PATTERNS = ("baseline", "chaining")

_LOCK = threading.Lock()


class DemoLimitError(Exception):
    """A limit was reached; the message is safe to show to visitors."""


def _num(secrets: Mapping[str, Any], key: str, default: float, lo: float, hi: float) -> float:
    try:
        value = float(secrets.get(key, default))
    except (TypeError, ValueError):
        value = default
    return min(max(value, lo), hi)


@dataclass(frozen=True)
class DemoConfig:
    api_key: str
    monthly_cap_usd: float = 5.0
    daily_cap_usd: float = 0.25
    review_cap_usd: float = 0.05
    per_session: int = 3
    per_visitor_per_day: int = 5
    max_input_chars: int = 20_000
    ledger_path: Path = Path.home() / ".canary" / "demo_ledger.json"
    salt: str = ""

    @classmethod
    def from_secrets(cls, secrets: Mapping[str, Any] | None) -> DemoConfig | None:
        """None when the owner hasn't configured a key (the app then offers bring-your-own-key only)."""
        if not secrets:
            return None
        key = str(secrets.get("ANTHROPIC_API_KEY", "") or "").strip()
        if not key.startswith("sk-ant-"):
            return None
        monthly = _num(secrets, "DEMO_MONTHLY_CAP_USD", 5.0, 0.0, 1000.0)
        return cls(
            api_key=key,
            monthly_cap_usd=monthly,
            daily_cap_usd=_num(secrets, "DEMO_DAILY_CAP_USD", round(monthly / 20, 2), 0.0, monthly),
            review_cap_usd=_num(secrets, "DEMO_REVIEW_CAP_USD", 0.05, 0.005, 1.0),
            per_session=int(_num(secrets, "DEMO_REVIEWS_PER_SESSION", 3, 0, 100)),
            per_visitor_per_day=int(_num(secrets, "DEMO_REVIEWS_PER_VISITOR_PER_DAY", 5, 0, 500)),
            max_input_chars=int(_num(secrets, "DEMO_MAX_INPUT_CHARS", 20_000, 1_000, 80_000)),
            ledger_path=Path(str(secrets.get("DEMO_LEDGER_PATH", Path.home() / ".canary" / "demo_ledger.json"))),
            # a per-deployment salt so visitor hashes can't be matched to IPs elsewhere
            salt=hashlib.sha256(("canary-visitor:" + key[-12:]).encode()).hexdigest()[:16],
        )

    def visitor_id(self, ip: str | None, session_id: str) -> str:
        raw = ip or f"session:{session_id}"
        return hashlib.sha256(f"{self.salt}:{raw}".encode()).hexdigest()[:16]


@dataclass
class Reservation:
    id: str
    amount: float
    visitor: str


class Ledger:
    """A JSON file of spend per month and day, and reviews per visitor per day.

    Updates are serialised with a process lock plus an OS file lock, and written
    atomically (temp file + rename), so a crash never leaves a half-written file.
    """

    def __init__(self, cfg: DemoConfig, now: callable = time.time) -> None:  # type: ignore[valid-type]
        self.cfg = cfg
        self.path = cfg.ledger_path
        self.now = now

    # ------------------------------------------------------------ storage
    def _keys(self) -> tuple[str, str]:
        d = datetime.fromtimestamp(self.now(), tz=UTC)
        return d.strftime("%Y-%m"), d.strftime("%Y-%m-%d")

    def _load(self) -> dict[str, Any]:
        try:
            data = json.loads(self.path.read_text(encoding="utf-8"))
            return data if isinstance(data, dict) else {}
        except (OSError, ValueError):
            return {}

    def _save(self, data: dict[str, Any]) -> None:
        self.path.parent.mkdir(parents=True, exist_ok=True)
        tmp = self.path.with_suffix(".tmp")
        tmp.write_text(json.dumps(data), encoding="utf-8")
        os.replace(tmp, self.path)

    @contextlib.contextmanager
    def _locked(self):
        with _LOCK:
            self.path.parent.mkdir(parents=True, exist_ok=True)
            with open(self.path.with_suffix(".lock"), "a+") as fh:
                try:
                    import fcntl

                    fcntl.flock(fh, fcntl.LOCK_EX)
                except ImportError:  # pragma: no cover - Windows dev machines
                    pass
                data = self._load()
                month, day = self._keys()
                # keep only the current month / day so the file stays tiny
                data = {
                    "month": month,
                    "day": day,
                    "month_spent": data.get("month_spent", 0.0) if data.get("month") == month else 0.0,
                    "day_spent": data.get("day_spent", 0.0) if data.get("day") == day else 0.0,
                    "reserved": data.get("reserved", {}) if data.get("day") == day else {},
                    "visitors": data.get("visitors", {}) if data.get("day") == day else {},
                    "reviews": data.get("reviews", 0) if data.get("month") == month else 0,
                }
                yield data
                self._save(data)

    # ------------------------------------------------------------ API
    def status(self) -> dict[str, float]:
        with self._locked() as d:
            in_flight = sum(r["amount"] for r in d["reserved"].values())
            return {
                "month_spent": d["month_spent"],
                "day_spent": d["day_spent"],
                "in_flight": in_flight,
                "month_left": max(0.0, self.cfg.monthly_cap_usd - d["month_spent"] - in_flight),
                "day_left": max(0.0, self.cfg.daily_cap_usd - d["day_spent"] - in_flight),
                "reviews": d["reviews"],
            }

    def reserve(self, visitor: str, session_reviews: int, input_chars: int) -> Reservation:
        cfg = self.cfg
        if input_chars > cfg.max_input_chars:
            raise DemoLimitError(
                f"The free AI review takes up to {cfg.max_input_chars:,} characters; this is {input_chars:,}. "
                "Trim it to the file you care about, or use your own API key."
            )
        if session_reviews >= cfg.per_session:
            raise DemoLimitError(
                f"This session has used its {cfg.per_session} free AI reviews. The static scan stays free and unlimited."
            )
        amount = cfg.review_cap_usd
        with self._locked() as d:
            # drop reservations orphaned by a crashed session (older than 10 minutes)
            cutoff = self.now() - 600
            d["reserved"] = {k: v for k, v in d["reserved"].items() if v.get("t", 0) >= cutoff}
            in_flight = sum(r["amount"] for r in d["reserved"].values())
            if d["visitors"].get(visitor, 0) >= cfg.per_visitor_per_day:
                raise DemoLimitError(
                    f"You've used today's {cfg.per_visitor_per_day} free AI reviews. They reset at 00:00 UTC."
                )
            if d["month_spent"] + in_flight + amount > cfg.monthly_cap_usd:
                raise DemoLimitError(
                    "The free AI review budget for this month is used up. The static scan still works, or bring your own API key."
                )
            if d["day_spent"] + in_flight + amount > cfg.daily_cap_usd:
                raise DemoLimitError(
                    "Today's free AI review budget is used up; it resets at 00:00 UTC. The static scan still works, or bring your own API key."
                )
            rid = hashlib.sha256(f"{visitor}{self.now()}{in_flight}".encode()).hexdigest()[:12]
            d["reserved"][rid] = {"amount": amount, "t": self.now()}
            d["visitors"][visitor] = d["visitors"].get(visitor, 0) + 1
            return Reservation(rid, amount, visitor)

    def settle(self, res: Reservation, actual_usd: float) -> None:
        """Replace the reservation with the real cost. Safe to call once per reservation."""
        with self._locked() as d:
            d["reserved"].pop(res.id, None)
            spent = max(0.0, float(actual_usd))
            d["month_spent"] = round(d["month_spent"] + spent, 6)
            d["day_spent"] = round(d["day_spent"] + spent, 6)
            d["reviews"] += 1
