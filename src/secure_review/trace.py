"""Per-run trace files: one JSON object per line (JSONL) under traces/.

JSONL rather than one big JSON document because it is append-only: if a run
crashes or hits the budget cap halfway, every step up to that point is already
on disk. `python -m secure_review.trace traces/<run>.jsonl` pretty-prints one.
"""

from __future__ import annotations

import hashlib
import json
import re
import sys
import threading
import uuid
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

_SECRET_RE = re.compile(r"sk-ant-[A-Za-z0-9_\-]{6,}")


def redact(text: str) -> str:
    """Mask anything that looks like an Anthropic key. Defence in depth only:
    the key is never passed to our code in the first place."""
    return _SECRET_RE.sub("sk-ant-***REDACTED***", text)


def new_run_id(pattern: str) -> str:
    ts = datetime.now(UTC).strftime("%Y%m%dT%H%M%SZ")
    return f"{ts}-{pattern}-{uuid.uuid4().hex[:6]}"


def sha256(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()[:16]


class Tracer:
    """Thread-safe JSONL writer. Pass ``path=None`` to keep events in memory only (tests)."""

    def __init__(self, run_id: str, trace_dir: Path | None, *, max_text_chars: int = 4000) -> None:
        self.run_id = run_id
        self.max_text_chars = max_text_chars
        self.events: list[dict[str, Any]] = []
        self._lock = threading.Lock()
        self.path: Path | None = None
        if trace_dir is not None:
            trace_dir.mkdir(parents=True, exist_ok=True)
            self.path = trace_dir / f"{run_id}.jsonl"

    def clip(self, text: str) -> str:
        if len(text) <= self.max_text_chars:
            return text
        return text[: self.max_text_chars] + f"... [clipped {len(text) - self.max_text_chars} chars]"

    def log(self, kind: str, **data: Any) -> None:
        event = {"ts": datetime.now(UTC).isoformat(), "run_id": self.run_id, "kind": kind, **data}
        line = redact(json.dumps(event, default=str, ensure_ascii=False))
        with self._lock:
            self.events.append(json.loads(line))
            if self.path is not None:
                with self.path.open("a", encoding="utf-8") as fh:
                    fh.write(line + "\n")

    def cost_since(self, start_idx: int) -> float:
        """Cost of every call logged since start_idx, including calls that ended in a
        refusal or invalid output (those are billed too)."""
        return sum(e["cost_usd"] for e in self.events[start_idx:] if e["kind"] == "llm_call")

    def totals(self) -> dict[str, float]:
        calls = [e for e in self.events if e["kind"] == "llm_call"]
        return {
            "calls": len(calls),
            "input_tokens": sum(e["usage"]["input_tokens"] for e in calls),
            "output_tokens": sum(e["usage"]["output_tokens"] for e in calls),
            "cost_usd": round(sum(e["cost_usd"] for e in calls), 6),
            "latency_s": round(sum(e["latency_s"] for e in calls), 3),
        }


def _pretty(path: Path) -> None:
    for raw in path.read_text(encoding="utf-8").splitlines():
        e = json.loads(raw)
        if e["kind"] == "llm_call":
            u = e["usage"]
            print(
                f"[{e['step']}] {e['model_served']}  in={u['input_tokens']} out={u['output_tokens']} "
                f"${e['cost_usd']:.4f}  {e['latency_s']:.2f}s  stop={e['stop_reason']}"
            )
        else:
            print(f"[{e['kind']}] " + json.dumps({k: v for k, v in e.items() if k not in {"ts", "run_id", "kind"}}))


if __name__ == "__main__":  # pragma: no cover
    _pretty(Path(sys.argv[1]))
