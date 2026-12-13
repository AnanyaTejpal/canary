"""Metrics over matched results. Pure Python (no numpy) so the formulas are readable.

Definitions:
  * precision, recall and F1 are MICRO-averaged: TP/FP/FN are summed over all
    files first, then the ratios are taken. Macro-averaging per file would let a
    file with one bug weigh as much as a file with five.
  * precision is undefined (None) when a run made no predictions at all, rather
    than silently 0 or 1; recall is undefined when there are no labels (clean-only
    subsets). F1 is None if either is None.
  * clean_file_fp_rate: share of clean files with at least one finding. This is
    the "how often does it cry wolf" number.
  * latency p50/p95: per-file wall-clock, linear interpolation between ranks
    (same as numpy's default).
  * Across repeated runs: mean and sample standard deviation (n-1).
  * bootstrap_f1_ci: resample FILES with replacement, recompute micro F1; the
    interval reflects how much the score depends on which files we happened to pick.
"""

from __future__ import annotations

import math
import random
import statistics
from collections.abc import Sequence
from dataclasses import dataclass

from secure_review.evaluation.matching import MatchResult


@dataclass(frozen=True)
class FileOutcome:
    """One reviewer, one case, one run."""

    case_id: str
    split: str
    tp: int
    fp: int
    fn: int
    duplicates: int
    cost_usd: float
    latency_s: float
    flags: tuple[str, ...] = ()

    @classmethod
    def from_match(
        cls,
        case_id: str,
        split: str,
        m: MatchResult,
        cost_usd: float,
        latency_s: float,
        flags: Sequence[str] = (),
    ) -> FileOutcome:
        return cls(case_id, split, m.tp, m.fp, m.fn, m.duplicates, cost_usd, latency_s, tuple(flags))


@dataclass(frozen=True)
class RunMetrics:
    n_files: int
    tp: int
    fp: int
    fn: int
    duplicates: int
    precision: float | None
    recall: float | None
    f1: float | None
    clean_file_fp_rate: float | None
    cost_per_file: float
    latency_p50: float
    latency_p95: float
    error_files: int  # files with any flag (refusal, schema_invalid, ...)


def prf(tp: int, fp: int, fn: int) -> tuple[float | None, float | None, float | None]:
    precision = tp / (tp + fp) if (tp + fp) else None
    recall = tp / (tp + fn) if (tp + fn) else None
    if precision is None or recall is None:
        return precision, recall, None
    f1 = 0.0 if precision + recall == 0 else 2 * precision * recall / (precision + recall)
    return precision, recall, f1


def percentile(values: Sequence[float], q: float) -> float:
    if not values:
        raise ValueError("percentile of empty sequence")
    if not 0 <= q <= 100:
        raise ValueError("q must be in [0, 100]")
    xs = sorted(values)
    pos = (len(xs) - 1) * q / 100
    lo, hi = math.floor(pos), math.ceil(pos)
    return xs[lo] + (xs[hi] - xs[lo]) * (pos - lo)


def run_metrics(outcomes: Sequence[FileOutcome]) -> RunMetrics:
    if not outcomes:
        raise ValueError("no outcomes")
    tp = sum(o.tp for o in outcomes)
    fp = sum(o.fp for o in outcomes)
    fn = sum(o.fn for o in outcomes)
    p, r, f = prf(tp, fp, fn)
    clean = [o for o in outcomes if o.split == "clean"]
    clean_rate = sum(1 for o in clean if o.fp > 0) / len(clean) if clean else None
    lat = [o.latency_s for o in outcomes]
    return RunMetrics(
        n_files=len(outcomes),
        tp=tp,
        fp=fp,
        fn=fn,
        duplicates=sum(o.duplicates for o in outcomes),
        precision=p,
        recall=r,
        f1=f,
        clean_file_fp_rate=clean_rate,
        cost_per_file=sum(o.cost_usd for o in outcomes) / len(outcomes),
        latency_p50=percentile(lat, 50),
        latency_p95=percentile(lat, 95),
        error_files=sum(1 for o in outcomes if o.flags),
    )


@dataclass(frozen=True)
class MeanStd:
    mean: float | None
    std: float | None  # None when fewer than 2 defined values
    n: int

    def fmt(self, digits: int = 3) -> str:
        if self.mean is None:
            return "n/a"
        if self.std is None:
            return f"{self.mean:.{digits}f}"
        return f"{self.mean:.{digits}f} ± {self.std:.{digits}f}"


def mean_std(values: Sequence[float | None]) -> MeanStd:
    xs = [v for v in values if v is not None]
    if not xs:
        return MeanStd(None, None, 0)
    return MeanStd(statistics.fmean(xs), statistics.stdev(xs) if len(xs) > 1 else None, len(xs))


def bootstrap_f1_ci(
    outcomes: Sequence[FileOutcome],
    *,
    n_resamples: int = 2000,
    alpha: float = 0.05,
    seed: int = 0,
) -> tuple[float, float] | None:
    """Percentile bootstrap CI for micro F1, resampling files. Seeded: same input, same CI."""
    if not outcomes:
        return None
    rng = random.Random(seed)  # noqa: S311 - statistics, not security; seeded for reproducibility
    scores: list[float] = []
    for _ in range(n_resamples):
        sample = [outcomes[rng.randrange(len(outcomes))] for _ in outcomes]
        _, _, f = prf(sum(o.tp for o in sample), sum(o.fp for o in sample), sum(o.fn for o in sample))
        if f is not None:
            scores.append(f)
    if not scores:
        return None
    return percentile(scores, 100 * alpha / 2), percentile(scores, 100 * (1 - alpha / 2))
