"""Run every pattern over every case, N times, and write one JSON record per (pattern, case, run).

Design choices:
  * One record per line in ``records.jsonl``, appended as soon as a review ends.
    A crash, Ctrl-C or the budget cap loses at most the review in flight, and
    ``--resume`` skips everything already recorded.
  * Every review gets its own Tracer (so tokens and cost are attributable to one
    pattern on one case) but they all share ONE BudgetGuard: ``--budget`` is a hard
    cap on the whole eval, not on each call.
  * ``BudgetExceededError`` stops the eval cleanly. Model-behaviour failures
    (refusal, bad JSON, truncation) don't: the pattern turns them into flags and
    the record counts them as errors.
  * The manifest stores the dataset fingerprint. Resuming against changed labels
    is refused, because mixing two label sets in one table would be meaningless.
  * Matching happens here, at write time, and the false positives are stored with
    the record, so adjudication (LABELING.md step 4) reads one file.
"""

from __future__ import annotations

import json
import random
import subprocess
import threading
import time
from collections.abc import Callable, Sequence
from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from secure_review import baseline
from secure_review.baseline import load_files
from secure_review.config import REPO_ROOT, Settings
from secure_review.evaluation.dataset import Case, CweGroups, dataset_fingerprint
from secure_review.evaluation.matching import match_findings
from secure_review.gate import gate_findings
from secure_review.llm import AnthropicLike, BudgetExceededError, BudgetGuard, LLMClient
from secure_review.patterns import agent, augmented, chaining, evaluator, orchestrator, parallel, routing
from secure_review.schema import Report
from secure_review.trace import Tracer

RESULTS_DIR = REPO_ROOT / "evals" / "results"

ReviewFn = Callable[[Case, dict[str, str], LLMClient, str | None], Report]


def _baseline_gated(case: Case, files: dict[str, str], client: LLMClient, model: str | None) -> Report:
    """Ablation: the baseline plus the deterministic gate that chaining, evaluator
    and agent all end with. Without this row, any precision gain in those
    patterns could be the gate's doing rather than the pattern's."""
    r = baseline.review(case.case_id, files, client, model=model)
    decision = gate_findings(r.findings, files, min_confidence=client.settings.patterns.gate_min_confidence)
    stats = dict(r.stats, gate_rejected=float(len(decision.rejected)))
    return r.model_copy(update={"pattern": "baseline_gated", "findings": decision.kept, "stats": stats})


PATTERNS: dict[str, ReviewFn] = {
    "baseline": lambda c, f, cl, m: baseline.review(c.case_id, f, cl, model=m),
    "baseline_gated": _baseline_gated,
    "augmented": lambda c, f, cl, m: augmented.review(c.case_id, c.root, f, cl, model=m),
    "chaining": lambda c, f, cl, m: chaining.review(c.case_id, f, cl, model=m),
    "routing": lambda c, f, cl, m: routing.review(c.case_id, f, cl, model=m),
    "sectioning": lambda c, f, cl, m: parallel.review_sectioning(c.case_id, f, cl, model=m),
    "voting": lambda c, f, cl, m: parallel.review_voting(c.case_id, f, cl, model=m),
    "orchestrator": lambda c, f, cl, m: orchestrator.review(c.case_id, f, cl, model=m),
    "evaluator": lambda c, f, cl, m: evaluator.review(c.case_id, f, cl, model=m),
    "agent": lambda c, f, cl, m: agent.review(c.case_id, c.root, f, cl, checkpoint=agent.auto_approve, model=m),
}


def case_kind(case: Case) -> str:
    """'repo' for multi-file mini-repos, otherwise the label split."""
    return "repo" if "-repo-" in case.case_id else case.label.split.value


# ------------------------------------------------------------------ sampling


def sample_cases(cases: Sequence[Case], n: int | None, seed: int = 0) -> list[Case]:
    """Stratified, seeded sample: every kind (seeded/public/clean/repo) keeps
    roughly its share, so a 10-case smoke run still contains clean files.
    Same seed, same cases."""
    if n is None or n >= len(cases):
        return sorted(cases, key=lambda c: c.case_id)
    if n <= 0:
        raise ValueError("--sample must be positive")
    rng = random.Random(seed)  # noqa: S311 - sampling, not security
    strata: dict[str, list[Case]] = {}
    for c in sorted(cases, key=lambda c: c.case_id):
        strata.setdefault(case_kind(c), []).append(c)
    for bucket in strata.values():
        rng.shuffle(bucket)
    # Largest-remainder allocation, at least one per stratum while n allows.
    total = len(cases)
    quotas = {k: n * len(v) / total for k, v in strata.items()}
    alloc = {k: int(q) for k, q in quotas.items()}
    for k in sorted(strata, key=lambda k: -len(strata[k])):
        if alloc[k] == 0 and sum(alloc.values()) < n:
            alloc[k] = 1
    for k in sorted(quotas, key=lambda k: quotas[k] - int(quotas[k]), reverse=True):
        if sum(alloc.values()) >= n:
            break
        if alloc[k] < len(strata[k]):
            alloc[k] += 1
    while sum(alloc.values()) > n:
        k = max(alloc, key=lambda k: alloc[k])
        alloc[k] -= 1
    picked = [c for k, bucket in strata.items() for c in bucket[: alloc[k]]]
    return sorted(picked, key=lambda c: c.case_id)


# ------------------------------------------------------------------ records


def usage_totals(tracer: Tracer) -> dict[str, int]:
    keys = ("input_tokens", "output_tokens", "cache_creation_input_tokens", "cache_read_input_tokens")
    out = dict.fromkeys(keys, 0)
    calls = 0
    for e in tracer.events:
        if e["kind"] != "llm_call":
            continue
        calls += 1
        for k in keys:
            out[k] += int(e.get("usage", {}).get(k, 0))
    out["llm_calls"] = calls
    return out


def make_record(
    *,
    eval_id: str,
    run_idx: int,
    pattern: str,
    case: Case,
    report: Report,
    usage: dict[str, int],
    groups: CweGroups,
) -> dict[str, Any]:
    m = match_findings(list(report.findings), case.label.vulnerabilities, groups)
    return {
        "eval_id": eval_id,
        "run_idx": run_idx,
        "pattern": pattern,
        "model": report.model,
        "case_id": case.case_id,
        "split": case.label.split.value,
        "kind": case_kind(case),
        "language": case.label.language.value,
        "n_labels": len(case.label.vulnerabilities),
        "tp": m.tp,
        "fp": m.fp,
        "fn": m.fn,
        "duplicates": m.duplicates,
        "cost_usd": report.cost_usd,
        "latency_s": report.latency_s,
        "flags": list(report.flags),
        "stats": report.stats,
        "meta": report.meta,
        "usage": usage,
        "acceptable_routes": list(case.label.acceptable_routes),
        "matched": [[f.file, f.line_start, f.cwe_id, v.id] for f, v in m.true_positives],
        "false_positives": [
            {"file": f.file, "line_start": f.line_start, "line_end": f.line_end, "cwe_id": f.cwe_id, "title": f.title}
            for f in m.false_positives
        ],
        "false_negatives": [v.id for v in m.false_negatives],
        "finished_at": datetime.now(UTC).isoformat(timespec="seconds"),
    }


def read_records(path: Path) -> list[dict[str, Any]]:
    if not path.exists():
        return []
    out = []
    for line in path.read_text(encoding="utf-8").splitlines():
        if line.strip():
            out.append(json.loads(line))
    return out


def _git_commit() -> str:
    try:
        res = subprocess.run(
            ["git", "rev-parse", "--short", "HEAD"],  # noqa: S607
            cwd=REPO_ROOT,
            capture_output=True,
            text=True,
            check=False,
            timeout=5,
        )
        return res.stdout.strip() or "unknown"
    except (OSError, subprocess.SubprocessError):
        return "unknown"


# ------------------------------------------------------------------ the eval


@dataclass
class EvalConfig:
    patterns: list[str]
    runs: int
    model: str | None
    sample: int | None
    seed: int
    workers: int


@dataclass
class EvalOutcome:
    eval_dir: Path
    done: int
    skipped: int
    planned: int
    stopped_by_budget: bool
    spent_usd: float
    error: str | None = None


def new_eval_id(model: str) -> str:
    stamp = datetime.now(UTC).strftime("%Y%m%dT%H%M%SZ")
    return f"{stamp}-{model}"


def run_eval(
    cases: Sequence[Case],
    cfg: EvalConfig,
    settings: Settings,
    *,
    eval_dir: Path,
    dataset_dir: Path,
    groups: CweGroups,
    client_factory: Callable[[], AnthropicLike] | None = None,
    log: Callable[[str], None] = print,
) -> EvalOutcome:
    unknown = set(cfg.patterns) - set(PATTERNS)
    if unknown:
        raise ValueError(f"unknown pattern(s): {sorted(unknown)}; choose from {sorted(PATTERNS)}")
    model = cfg.model or settings.default_model
    fingerprint = dataset_fingerprint(dataset_dir)
    eval_dir.mkdir(parents=True, exist_ok=True)
    manifest_path = eval_dir / "manifest.json"
    records_path = eval_dir / "records.jsonl"

    selected = sample_cases(cases, cfg.sample, cfg.seed)
    manifest = {
        "eval_id": eval_dir.name,
        "created_at": datetime.now(UTC).isoformat(timespec="seconds"),
        "git_commit": _git_commit(),
        "model": model,
        "cheap_model": settings.cheap_model,
        "effort": settings.effort,
        "max_tokens": settings.max_tokens,
        "patterns": cfg.patterns,
        "runs": cfg.runs,
        "sample": cfg.sample,
        "seed": cfg.seed,
        "workers": cfg.workers,
        "budget_usd": settings.budget_usd,
        "dataset_fingerprint": fingerprint,
        "case_ids": [c.case_id for c in selected],
    }
    if manifest_path.exists():
        old = json.loads(manifest_path.read_text(encoding="utf-8"))
        if old["dataset_fingerprint"] != fingerprint:
            raise ValueError(
                f"labels changed since this eval started ({old['dataset_fingerprint']} -> {fingerprint}); "
                "start a new eval instead of resuming"
            )
        if old["model"] != model:
            raise ValueError(f"eval {eval_dir.name} used model {old['model']}, not {model}")
        manifest["created_at"] = old["created_at"]
    manifest_path.write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")

    done_keys = {(r["pattern"], r["case_id"], r["run_idx"]) for r in read_records(records_path)}
    jobs = [
        (run_idx, pattern, case)
        for run_idx in range(cfg.runs)
        for pattern in cfg.patterns
        for case in selected
        if (pattern, case.case_id, run_idx) not in done_keys
    ]
    planned = cfg.runs * len(cfg.patterns) * len(selected)
    skipped = planned - len(jobs)
    if skipped:
        log(f"resuming: {skipped} of {planned} reviews already recorded")

    guard = BudgetGuard(settings.budget_usd)
    sdk_client = client_factory() if client_factory else None
    write_lock = threading.Lock()
    stop = threading.Event()
    budget_hit = threading.Event()
    errors: list[str] = []
    trace_root = eval_dir / "traces"
    done = 0
    t_start = time.perf_counter()

    def one(run_idx: int, pattern: str, case: Case) -> dict[str, Any] | None:
        if stop.is_set():
            return None
        tracer = Tracer(f"{pattern}-{case.case_id}-r{run_idx}", trace_root)
        client = LLMClient(settings, tracer=tracer, budget=guard, client=sdk_client)
        files = load_files(case.root, list(case.label.files))
        try:
            report = PATTERNS[pattern](case, files, client, cfg.model)
        except BudgetExceededError:
            budget_hit.set()
            stop.set()
            return None
        except Exception as exc:  # noqa: BLE001 - API outage, bad input or a bug: stop, never record a fake zero
            errors.append(f"{pattern} on {case.case_id} (run {run_idx}): {type(exc).__name__}: {exc}")
            stop.set()
            return None
        rec = make_record(
            eval_id=eval_dir.name,
            run_idx=run_idx,
            pattern=pattern,
            case=case,
            report=report,
            usage=usage_totals(tracer),
            groups=groups,
        )
        with write_lock, records_path.open("a", encoding="utf-8") as fh:
            fh.write(json.dumps(rec) + "\n")
        return rec

    def progress(rec: dict[str, Any]) -> None:
        flags = f" flags={rec['flags']}" if rec["flags"] else ""
        log(
            f"[{done + skipped}/{planned}] r{rec['run_idx']} {rec['pattern']:<14} {rec['case_id']:<14} "
            f"tp={rec['tp']} fp={rec['fp']} fn={rec['fn']} ${rec['cost_usd']:.4f} "
            f"{rec['latency_s']:.1f}s{flags}"
        )

    if cfg.workers <= 1:
        for job in jobs:
            rec = one(*job)
            if rec is None:
                break
            done += 1
            progress(rec)
    else:
        with ThreadPoolExecutor(max_workers=cfg.workers) as pool:
            futures = [pool.submit(one, *job) for job in jobs]
            for fut in as_completed(futures):
                rec = fut.result()
                if rec is not None:
                    done += 1
                    progress(rec)

    spent = guard.spent_usd
    log(
        f"done: {done} new reviews, {skipped} resumed, {planned - skipped - done} not run; "
        f"spent ${spent:.4f} in {time.perf_counter() - t_start:.0f}s"
    )
    if budget_hit.is_set():
        log(f"STOPPED: budget cap ${settings.budget_usd:.2f} reached. Raise --budget and rerun with --resume.")
    for err in errors:
        log(f"STOPPED by error: {err}. Fix it, then rerun with --resume.")
    return EvalOutcome(eval_dir, done, skipped, planned, budget_hit.is_set(), spent, errors[0] if errors else None)
