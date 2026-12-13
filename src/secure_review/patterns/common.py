"""Bookkeeping shared by every pattern, so each pattern file is only its idea."""

from __future__ import annotations

import sys
import time
from collections.abc import Callable
from typing import TypeVar

from secure_review.llm import LLMClient, RefusalError, TruncatedOutputError
from secure_review.schema import Finding, Report, SchemaValidationError

T = TypeVar("T")


def run_cli(main: Callable[[], int]) -> int:
    """Run a pattern's CLI and turn the SDK's missing-credential error into one clear line."""
    try:
        return main()
    except TypeError as exc:
        if "authentication" not in str(exc).lower():
            raise
        print("No credentials found. Run `ant auth login` or set ANTHROPIC_API_KEY.", file=sys.stderr)
        return 2


# Failures caused by the model's behaviour. They become flags on the report (and
# count as zero findings) instead of crashing the run. Budget and API errors are
# NOT in this list: they must stop the run.
MODEL_FAILURES = (RefusalError, SchemaValidationError, TruncatedOutputError)


def failure_flag(exc: Exception) -> str:
    if isinstance(exc, RefusalError):
        return f"refusal:{exc.category}"
    if isinstance(exc, SchemaValidationError):
        return "schema_invalid"
    return "truncated"


class PatternRun:
    """Tracks cost, latency, flags and stats for one reviewer on one target."""

    def __init__(self, client: LLMClient, pattern: str, target: str, model: str | None) -> None:
        self.client = client
        self.pattern = pattern
        self.target = target
        self.model = model or client.settings.default_model
        self.flags: list[str] = []
        self.stats: dict[str, float] = {}
        self.meta: dict[str, str] = {}
        self._start_idx = len(client.tracer.events)
        self._t0 = time.perf_counter()

    def step(self, name: str, **data: object) -> None:
        """Log a planning step so the trace reads as a narrative of what the pattern did."""
        self.client.tracer.log("step", pattern=self.pattern, name=name, target=self.target, **data)

    def guard(self, fn: Callable[[], T]) -> T | None:
        try:
            return fn()
        except MODEL_FAILURES as exc:
            flag = failure_flag(exc)
            self.flags.append(flag)
            self.step("model_failure", flag=flag)
            return None

    def report(self, findings: list[Finding]) -> Report:
        events = self.client.tracer.events[self._start_idx :]
        self.stats.setdefault("llm_calls", sum(1 for e in events if e["kind"] == "llm_call"))
        r = Report(
            run_id=self.client.tracer.run_id,
            pattern=self.pattern,
            model=self.model,
            target=self.target,
            findings=findings,
            flags=self.flags,
            cost_usd=self.client.tracer.cost_since(self._start_idx),
            latency_s=time.perf_counter() - self._t0,
            stats=self.stats,
            meta=self.meta,
        )
        self.client.tracer.log(
            "report",
            pattern=self.pattern,
            target=self.target,
            n_findings=len(findings),
            flags=self.flags,
            stats=self.stats,
            meta=self.meta,
            cost_usd=r.cost_usd,
        )
        return r
