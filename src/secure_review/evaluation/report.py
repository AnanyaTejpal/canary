"""Turn ``records.jsonl`` into tables. Every number printed here is computed from
records; nothing is typed in by hand, and an incomplete pattern is labeled so.

Statistics, kept deliberately simple and stated in the output:
  * P / R / F1 per run (micro over files), then mean ± sample std over runs.
  * "F1 95% CI": percentile bootstrap that resamples CASES; a case contributes
    its TP/FP/FN summed over all runs. It answers "how much does the score depend
    on which cases we happened to write?"
  * "ΔF1 vs baseline": PAIRED bootstrap over the cases both patterns ran on.
    Pairing matters: the two patterns saw the same files, so case difficulty
    cancels out. If the interval contains 0, the verdict is "no measurable
    difference", whatever the point estimate says.
"""

from __future__ import annotations

import random
import re
from collections import Counter, defaultdict
from collections.abc import Sequence
from dataclasses import dataclass, field
from typing import Any

from secure_review.evaluation.metrics import FileOutcome, MeanStd, mean_std, percentile, prf, run_metrics
from secure_review.patterns.routing import misrouting_rate

README_START = "<!-- results:start -->"
README_END = "<!-- results:end -->"

Record = dict[str, Any]


def outcome(rec: Record) -> FileOutcome:
    return FileOutcome(
        case_id=rec["case_id"],
        split=rec["split"],
        tp=rec["tp"],
        fp=rec["fp"],
        fn=rec["fn"],
        duplicates=rec["duplicates"],
        cost_usd=rec["cost_usd"],
        latency_s=rec["latency_s"],
        flags=tuple(rec["flags"]),
    )


def _case_totals(records: Sequence[Record]) -> dict[str, tuple[int, int, int]]:
    acc: dict[str, list[int]] = defaultdict(lambda: [0, 0, 0])
    for r in records:
        a = acc[r["case_id"]]
        a[0] += r["tp"]
        a[1] += r["fp"]
        a[2] += r["fn"]
    return {k: (v[0], v[1], v[2]) for k, v in acc.items()}


def _f1(totals: Sequence[tuple[int, int, int]]) -> float | None:
    return prf(sum(t[0] for t in totals), sum(t[1] for t in totals), sum(t[2] for t in totals))[2]


def case_bootstrap_ci(
    records: Sequence[Record], *, n_resamples: int = 2000, alpha: float = 0.05, seed: int = 0
) -> tuple[float, float] | None:
    per_case = list(_case_totals(records).values())
    if not per_case:
        return None
    rng = random.Random(seed)  # noqa: S311 - statistics, seeded for reproducibility
    scores = []
    for _ in range(n_resamples):
        f = _f1([per_case[rng.randrange(len(per_case))] for _ in per_case])
        if f is not None:
            scores.append(f)
    if not scores:
        return None
    return percentile(scores, 100 * alpha / 2), percentile(scores, 100 * (1 - alpha / 2))


def paired_delta_ci(
    a: Sequence[Record], b: Sequence[Record], *, n_resamples: int = 2000, alpha: float = 0.05, seed: int = 0
) -> tuple[float, float, float] | None:
    """(point, low, high) for F1(a) - F1(b), resampling the cases both have."""
    ta, tb = _case_totals(a), _case_totals(b)
    common = sorted(set(ta) & set(tb))
    if not common:
        return None
    fa, fb = _f1([ta[c] for c in common]), _f1([tb[c] for c in common])
    if fa is None or fb is None:
        return None
    rng = random.Random(seed)  # noqa: S311
    deltas = []
    for _ in range(n_resamples):
        pick = [common[rng.randrange(len(common))] for _ in common]
        x, y = _f1([ta[c] for c in pick]), _f1([tb[c] for c in pick])
        if x is not None and y is not None:
            deltas.append(x - y)
    if not deltas:
        return None
    return fa - fb, percentile(deltas, 100 * alpha / 2), percentile(deltas, 100 * (1 - alpha / 2))


def verdict(delta: tuple[float, float, float] | None) -> str:
    if delta is None:
        return "n/a"
    _, lo, hi = delta
    if lo > 0:
        return "better"
    if hi < 0:
        return "worse"
    return "no measurable difference"


@dataclass
class PatternSummary:
    pattern: str
    n_records: int
    n_expected: int
    runs: int
    precision: MeanStd
    recall: MeanStd
    f1: MeanStd
    f1_ci: tuple[float, float] | None
    clean_fp_rate: MeanStd
    cost_per_file: MeanStd
    latency_p50: MeanStd
    latency_p95: MeanStd
    usd_per_tp: float | None
    error_reviews: int
    refusals: int
    delta_vs_baseline: tuple[float, float, float] | None
    by_kind: dict[str, dict[str, float | None]] = field(default_factory=dict)
    extras: dict[str, Any] = field(default_factory=dict)

    @property
    def complete(self) -> bool:
        return self.n_records >= self.n_expected


def _kind_metrics(records: Sequence[Record]) -> dict[str, dict[str, float | None]]:
    out: dict[str, dict[str, float | None]] = {}
    by_kind: dict[str, list[Record]] = defaultdict(list)
    for r in records:
        by_kind[r["kind"]].append(r)
    for kind, recs in sorted(by_kind.items()):
        tp, fp, fn = (sum(r[k] for r in recs) for k in ("tp", "fp", "fn"))
        p, rcl, f = prf(tp, fp, fn)
        reviews_with_fp = sum(1 for r in recs if r["fp"] > 0)
        out[kind] = {
            "precision": p,
            "recall": rcl,
            "f1": f,
            "reviews": float(len(recs)),
            "fp_review_rate": reviews_with_fp / len(recs) if recs else None,
        }
    return out


def _extras(pattern: str, records: Sequence[Record]) -> dict[str, Any]:
    ex: dict[str, Any] = {}
    if pattern == "routing":
        ex["misrouting_rate"] = misrouting_rate([(r["meta"].get("route"), r["acceptable_routes"]) for r in records])
        ex["cheap_model_share"] = (
            sum(1 for r in records if r["meta"].get("review_model") and r["meta"]["review_model"] != r["model"])
            / len(records)
            if records
            else None
        )
    if pattern == "agent":
        ex["stop_reasons"] = dict(Counter(r["meta"].get("stop_reason", "?") for r in records))
        ex["checkpoint"] = dict(Counter(r["meta"].get("checkpoint", "?") for r in records))
    if pattern == "orchestrator":
        ex["fallback_plans"] = sum(1 for r in records if r["meta"].get("plan") == "fallback")
    if pattern == "chaining":
        ex["early_exits"] = sum(1 for r in records if r["stats"].get("early_exit"))
    calls = [r["usage"].get("llm_calls", 0) for r in records]
    ex["llm_calls_per_review"] = sum(calls) / len(calls) if calls else None
    return ex


def summarize(records: Sequence[Record], manifest: dict[str, Any]) -> list[PatternSummary]:
    n_cases = len(manifest["case_ids"])
    runs = manifest["runs"]
    by_pattern: dict[str, list[Record]] = defaultdict(list)
    for r in records:
        by_pattern[r["pattern"]].append(r)
    baseline_recs = by_pattern.get("baseline", [])
    out = []
    for pattern in manifest["patterns"]:
        recs = by_pattern.get(pattern, [])
        if not recs:
            continue
        per_run: dict[int, list[FileOutcome]] = defaultdict(list)
        for r in recs:
            per_run[r["run_idx"]].append(outcome(r))
        rms = [run_metrics(v) for _, v in sorted(per_run.items())]
        total_tp = sum(r["tp"] for r in recs)
        out.append(
            PatternSummary(
                pattern=pattern,
                n_records=len(recs),
                n_expected=n_cases * runs,
                runs=len(per_run),
                precision=mean_std([m.precision for m in rms]),
                recall=mean_std([m.recall for m in rms]),
                f1=mean_std([m.f1 for m in rms]),
                f1_ci=case_bootstrap_ci(recs),
                clean_fp_rate=mean_std([m.clean_file_fp_rate for m in rms]),
                cost_per_file=mean_std([m.cost_per_file for m in rms]),
                latency_p50=mean_std([m.latency_p50 for m in rms]),
                latency_p95=mean_std([m.latency_p95 for m in rms]),
                usd_per_tp=sum(r["cost_usd"] for r in recs) / total_tp if total_tp else None,
                error_reviews=sum(1 for r in recs if r["flags"]),
                refusals=sum(1 for r in recs if any("refusal" in f for f in r["flags"])),
                delta_vs_baseline=(
                    paired_delta_ci(recs, baseline_recs) if pattern != "baseline" and baseline_recs else None
                ),
                by_kind=_kind_metrics(recs),
                extras=_extras(pattern, recs),
            )
        )
    return out


def summary_dict(s: PatternSummary) -> dict[str, Any]:
    def ms(m: MeanStd) -> dict[str, float | int | None]:
        return {"mean": m.mean, "std": m.std, "n": m.n}

    return {
        "pattern": s.pattern,
        "complete": s.complete,
        "n_records": s.n_records,
        "n_expected": s.n_expected,
        "runs": s.runs,
        "precision": ms(s.precision),
        "recall": ms(s.recall),
        "f1": ms(s.f1),
        "f1_ci95": s.f1_ci,
        "delta_f1_vs_baseline": s.delta_vs_baseline,
        "verdict": verdict(s.delta_vs_baseline) if s.pattern != "baseline" else "reference",
        "clean_fp_rate": ms(s.clean_fp_rate),
        "cost_per_file_usd": ms(s.cost_per_file),
        "usd_per_true_positive": s.usd_per_tp,
        "latency_p50_s": ms(s.latency_p50),
        "latency_p95_s": ms(s.latency_p95),
        "error_reviews": s.error_reviews,
        "refusals": s.refusals,
        "by_kind": s.by_kind,
        "extras": s.extras,
    }


# ------------------------------------------------------------------ rendering


def _pct(x: float | None) -> str:
    return "n/a" if x is None else f"{100 * x:.0f}%"


def _num(x: float | None, d: int = 2) -> str:
    return "n/a" if x is None else f"{x:.{d}f}"


def _ci(ci: tuple[float, float] | None) -> str:
    return "n/a" if ci is None else f"[{ci[0]:.2f}, {ci[1]:.2f}]"


def _delta(d: tuple[float, float, float] | None) -> str:
    return "n/a" if d is None else f"{d[0]:+.2f} [{d[1]:+.2f}, {d[2]:+.2f}]"


def _usd(m: MeanStd) -> str:
    if m.mean is None:
        return "n/a"
    return f"${m.mean:.4f}" if m.std is None else f"${m.mean:.4f} ± {m.std:.4f}"


def main_table(summaries: Sequence[PatternSummary]) -> str:
    head = (
        "| Pattern | Precision | Recall | F1 | F1 95% CI | ΔF1 vs baseline [95% CI] | Verdict "
        "| Clean-file FP rate | $ / file | $ / true positive | p50 s | p95 s | Errors |\n"
        "|---|---|---|---|---|---|---|---|---|---|---|---|---|\n"
    )
    rows = []
    for s in summaries:
        name = s.pattern if s.complete else f"{s.pattern} (incomplete {s.n_records}/{s.n_expected})"
        rows.append(
            f"| {name} | {s.precision.fmt(2)} | {s.recall.fmt(2)} | {s.f1.fmt(2)} | {_ci(s.f1_ci)} "
            f"| {_delta(s.delta_vs_baseline) if s.pattern != 'baseline' else '—'} "
            f"| {verdict(s.delta_vs_baseline) if s.pattern != 'baseline' else 'reference'} "
            f"| {s.clean_fp_rate.fmt(2)} | {_usd(s.cost_per_file)} | "
            f"{'n/a' if s.usd_per_tp is None else f'${s.usd_per_tp:.4f}'} "
            f"| {s.latency_p50.fmt(1)} | {s.latency_p95.fmt(1)} | {s.error_reviews} |"
        )
    return head + "\n".join(rows) + "\n"


def kind_table(summaries: Sequence[PatternSummary]) -> str:
    kinds = sorted({k for s in summaries for k in s.by_kind})
    cols = []
    for k in kinds:
        cols.append(f"{k}: share of reviews with a FP" if k == "clean" else f"{k}: F1")
    head = "| Pattern | " + " | ".join(cols) + " |\n|---|" + "---|" * len(kinds) + "\n"
    rows = []
    for s in summaries:
        cells = []
        for k in kinds:
            m = s.by_kind.get(k)
            if m is None:
                cells.append("—")
            elif k == "clean":
                cells.append(_pct(m["fp_review_rate"]))
            else:
                cells.append(_num(m["f1"]))
        rows.append(f"| {s.pattern} | " + " | ".join(cells) + " |")
    return head + "\n".join(rows) + "\n"


def extras_lines(summaries: Sequence[PatternSummary]) -> str:
    lines = []
    for s in summaries:
        ex = dict(s.extras)
        calls = ex.pop("llm_calls_per_review", None)
        parts = [f"{calls:.1f} LLM calls per review" if calls is not None else ""]
        if s.refusals:
            parts.append(f"{s.refusals} refusals")
        for k, v in ex.items():
            if isinstance(v, float):
                parts.append(f"{k.replace('_', ' ')} {_pct(v)}")
            elif v is not None:
                parts.append(f"{k.replace('_', ' ')} {v}")
        lines.append(f"- **{s.pattern}**: " + "; ".join(p for p in parts if p))
    return "\n".join(lines) + "\n"


def provenance(manifest: dict[str, Any], records: Sequence[Record]) -> str:
    total = sum(r["cost_usd"] for r in records)
    return (
        f"Eval `{manifest['eval_id']}`: model `{manifest['model']}` (effort {manifest['effort']}), "
        f"{len(manifest['case_ids'])} cases, {manifest['runs']} run(s), "
        f"dataset fingerprint `{manifest['dataset_fingerprint']}`, commit `{manifest['git_commit']}`, "
        f"started {manifest['created_at']}. Total spend ${total:.2f}."
    )


def render_markdown(summaries: Sequence[PatternSummary], manifest: dict[str, Any], records: Sequence[Record]) -> str:
    sample_note = (
        f"\n> **Sample run** ({manifest['sample']} cases, seed {manifest['seed']}). Not the full dataset.\n"
        if manifest.get("sample")
        else ""
    )
    return (
        f"{provenance(manifest, records)}\n{sample_note}\n"
        f"{main_table(summaries)}\n"
        "Precision, recall and F1 are micro-averaged per run, shown as mean ± std over runs. "
        "The F1 CI resamples cases. ΔF1 is a paired bootstrap against `baseline` on the same cases; "
        "an interval containing 0 means no measurable difference. "
        "`baseline_gated` is the baseline plus the same deterministic gate the multi-step patterns use.\n\n"
        f"**By case type** (seeded = written for this repo; public = excerpts of well-known vulnerable apps, "
        f"likely seen in training; repo = multi-file).\n\n{kind_table(summaries)}\n"
        f"**Pattern details**\n\n{extras_lines(summaries)}"
    )


def update_readme(readme: str, block: str) -> str:
    pattern = re.compile(re.escape(README_START) + r".*?" + re.escape(README_END), re.DOTALL)
    if not pattern.search(readme):
        raise ValueError(f"README has no {README_START} ... {README_END} markers")
    return pattern.sub(lambda _: f"{README_START}\n{block.rstrip()}\n{README_END}", readme)
