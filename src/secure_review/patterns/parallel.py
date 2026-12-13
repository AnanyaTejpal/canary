"""Parallelization: sectioning and voting.

Building effective agents names two variants, and both are here:

SECTIONING: split the task into independent subtasks run concurrently.
  One reviewer per vulnerability class, each told to look ONLY for its class.
  Hypothesis: narrower attention raises recall. Cost: ~len(SECTIONS) times the
  baseline's input tokens, and cross-section duplicates to merge.

VOTING: run the same task several times and aggregate.
  N reviewers with deliberately different framings (neutral, attacker,
  skeptical auditor). A finding is reported only if at least ``threshold``
  reviewers independently flag it. Hypothesis: fewer false positives (a
  hallucinated finding rarely repeats), at some recall cost (a real bug only one
  reviewer spots is dropped). The article itself uses vulnerability review as
  its voting example.

Why prompt diversity instead of temperature: sampling parameters are rejected
(400) on current models, so independent samples of one prompt are less diverse
than they would be on older models. Different framings are the lever we have.
Run-to-run nondeterminism still adds some variance on top.

Concurrency uses threads: the SDK client is thread-safe and the budget guard
reserves each call's worst case under a lock, so the cap holds with N calls in flight.

Run: python -m secure_review.patterns.parallel evals/datasets/code/py-seed-006 --mode voting
"""

from __future__ import annotations

import argparse
import sys
from collections.abc import Callable
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field
from pathlib import Path

from secure_review.baseline import discover_files, load_files
from secure_review.config import load_settings
from secure_review.evaluation.dataset import CweGroups
from secure_review.evaluation.matching import lines_overlap
from secure_review.gate import gate_findings
from secure_review.llm import BudgetExceededError, LLMClient
from secure_review.patterns.common import MODEL_FAILURES, PatternRun, failure_flag, run_cli
from secure_review.prompts import REVIEWER_SYSTEM, render_files
from secure_review.schema import Finding, Report
from secure_review.trace import Tracer, new_run_id

# ----------------------------------------------------------------- sectioning

SECTIONS: dict[str, str] = {
    "injection": "SQL injection (CWE-89), OS command injection (CWE-78) and code injection / eval (CWE-94)",
    "path_traversal": "path traversal and file-path manipulation (CWE-22)",
    "xss": "cross-site scripting: untrusted data in HTML or script output (CWE-79)",
    "secrets": "hardcoded credentials, tokens and keys, including fallback defaults (CWE-798)",
    "deserialization": "deserialization of untrusted data: pickle, unsafe YAML, node-serialize (CWE-502)",
    "crypto_random": "weak password hashing (CWE-916), weak crypto (CWE-327) and predictable randomness (CWE-338)",
    "access_control": (
        "missing or inconsistent authorization (CWE-862) and object access by id without ownership checks (CWE-639)"
    ),
    "request_forgery": "SSRF (CWE-918), open redirect (CWE-601) and XXE (CWE-611)",
}


def section_system(name: str) -> str:
    return (
        f"{REVIEWER_SYSTEM}\n\n"
        f"SCOPE FOR THIS REVIEW: look only for {SECTIONS[name]}. Other vulnerability classes are "
        "covered by other reviewers; do not report them. An empty list is the right answer when "
        "this class is absent."
    )


# ----------------------------------------------------------------- voting

VOTER_FRAMINGS: list[tuple[str, str]] = [
    ("neutral", ""),
    (
        "attacker",
        "Approach this as an attacker: for every entry point, follow the attacker-controlled data to "
        "every operation it reaches and ask what you could make that operation do.",
    ),
    (
        "auditor",
        "Approach this as a skeptical auditor: report a finding only if you could describe a concrete "
        "exploit for it. False positives waste an engineer's time and are costly.",
    ),
]


def voter_system(i: int) -> tuple[str, str]:
    name, extra = VOTER_FRAMINGS[i % len(VOTER_FRAMINGS)]
    label = name if i < len(VOTER_FRAMINGS) else f"{name}{i // len(VOTER_FRAMINGS) + 1}"
    return label, (f"{REVIEWER_SYSTEM}\n\n{extra}" if extra else REVIEWER_SYSTEM)


@dataclass
class Cluster:
    members: list[tuple[int, Finding]] = field(default_factory=list)  # (voter index, finding)

    @property
    def representative(self) -> Finding:
        return max((f for _, f in self.members), key=lambda f: f.confidence)

    @property
    def voters(self) -> set[int]:
        return {v for v, _ in self.members}


def same_issue(a: Finding, b: Finding, groups: CweGroups, tol: int = 2) -> bool:
    """Same rule the evaluator uses to match a finding to a label, so a 'vote' means
    'these reviewers would be scored as finding the same bug'."""
    ga, gb = groups.group_of(a.cwe_id) or a.cwe_id, groups.group_of(b.cwe_id) or b.cwe_id
    return a.file == b.file and ga == gb and lines_overlap(a.line_start, a.line_end, b.line_start, b.line_end, tol)


def cluster_votes(ballots: list[list[Finding]], groups: CweGroups) -> list[Cluster]:
    """Greedy clustering, highest confidence first, so a cluster's anchor is its
    strongest member. A voter that reports the same bug twice still casts one vote."""
    tagged = sorted(
        ((v, f) for v, fs in enumerate(ballots) for f in fs),
        key=lambda vf: -vf[1].confidence,
    )
    clusters: list[Cluster] = []
    for v, f in tagged:
        for c in clusters:
            if same_issue(c.representative, f, groups):
                c.members.append((v, f))
                break
        else:
            clusters.append(Cluster([(v, f)]))
    return clusters


def tally(ballots: list[list[Finding]], threshold: int, groups: CweGroups) -> tuple[list[Finding], list[Cluster]]:
    """Keep clusters with >= threshold distinct voters. The reported confidence is
    the share of voters that agreed: an empirical number, unlike self-reported confidence."""
    n = len(ballots)
    kept = []
    clusters = cluster_votes(ballots, groups)
    for c in clusters:
        if len(c.voters) >= threshold:
            kept.append(c.representative.model_copy(update={"confidence": round(len(c.voters) / n, 3)}))
    return kept, clusters


# ----------------------------------------------------------------- shared runner


def fan_out(
    run: PatternRun,
    client: LLMClient,
    jobs: list[tuple[str, str, str]],  # (label, system prompt, user prompt)
    step_prefix: str,
    model: str | None = None,
) -> list[list[Finding] | None]:
    """Run one review per job concurrently. A model failure in one job is flagged and
    returns None for that job; budget exhaustion cancels everything and propagates."""

    def one(label: str, system: str, user: str) -> list[Finding] | None:
        try:
            out, _ = client.review(step=f"{step_prefix}.{label}", system=system, user=user, model=model or run.model)
            return out.findings
        except MODEL_FAILURES as exc:
            run.flags.append(f"{label}:{failure_flag(exc)}")
            run.step("job_failed", job=label, flag=failure_flag(exc))
            return None

    workers = max(1, min(client.settings.patterns.parallel_max_workers, len(jobs)))
    with ThreadPoolExecutor(max_workers=workers) as pool:
        futures = [pool.submit(one, *job) for job in jobs]
        results: list[list[Finding] | None] = []
        for fut in futures:
            try:
                results.append(fut.result())
            except BudgetExceededError:
                for other in futures:
                    other.cancel()
                raise
    return results


def review_sectioning(target: str, files: dict[str, str], client: LLMClient, *, model: str | None = None) -> Report:
    run = PatternRun(client, "parallel_sectioning", target, model)
    user = f"Review the following {len(files)} file(s) for security vulnerabilities.\n\n{render_files(files)}"
    jobs = [(name, section_system(name), user) for name in SECTIONS]
    run.step("fan_out", sections=list(SECTIONS))
    results = fan_out(run, client, jobs, "sectioning")

    merged = [f for fs in results if fs for f in fs]
    run.stats.update(sections=len(jobs), sections_failed=sum(r is None for r in results), raw_findings=len(merged))
    decision = gate_findings(merged, files, min_confidence=client.settings.patterns.gate_min_confidence)
    run.stats["gate_rejected"] = len(decision.rejected)
    run.step("merge", kept=len(decision.kept), rejected=decision.counts())
    return run.report(decision.kept)


def review_voting(
    target: str,
    files: dict[str, str],
    client: LLMClient,
    *,
    model: str | None = None,
    n: int | None = None,
    threshold: int | None = None,
) -> Report:
    opts = client.settings.patterns
    n = n or opts.voting_n
    threshold = threshold or opts.voting_threshold
    if not 1 <= threshold <= n:
        raise ValueError(f"threshold must be in [1, {n}], got {threshold}")
    run = PatternRun(client, "parallel_voting", target, model)
    user = f"Review the following {len(files)} file(s) for security vulnerabilities.\n\n{render_files(files)}"
    jobs = [(*voter_system(i), user) for i in range(n)]
    run.step("fan_out", voters=[job[0] for job in jobs], threshold=threshold)
    results = fan_out(run, client, jobs, "voting")

    # A failed voter abstains. It is not a "no" vote: we keep the threshold
    # absolute rather than shrinking it, and the flag records the abstention.
    ballots = [r or [] for r in results]
    groups = CweGroups.load()
    kept, clusters = tally(ballots, threshold, groups)
    for c in clusters:
        client.tracer.log(
            "vote",
            finding=c.representative.model_dump(include={"file", "line_start", "line_end", "cwe_id", "title"}),
            voters=sorted(c.voters),
            kept=len(c.voters) >= threshold,
        )
    decision = gate_findings(kept, files, min_confidence=0.0, groups=groups)  # structural checks only
    run.stats.update(
        voters=n,
        voters_failed=sum(r is None for r in results),
        clusters=len(clusters),
        clusters_below_threshold=sum(len(c.voters) < threshold for c in clusters),
        gate_rejected=len(decision.rejected),
    )
    run.step("tally", kept=len(decision.kept), dropped=run.stats["clusters_below_threshold"])
    return run.report(decision.kept)


MODES: dict[str, Callable[..., Report]] = {"sectioning": review_sectioning, "voting": review_voting}


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Parallel reviewers: sectioning or voting")
    ap.add_argument("path", type=Path, help="a case directory")
    ap.add_argument("--mode", choices=list(MODES), default="voting")
    ap.add_argument("--model", default=None)
    ap.add_argument("--budget", type=float, default=None)
    args = ap.parse_args(argv)

    settings = load_settings(model=args.model, budget_usd=args.budget)
    root = args.path.resolve()
    tracer = Tracer(new_run_id(f"parallel_{args.mode}"), settings.trace_dir)
    client = LLMClient(settings, tracer=tracer)
    report = MODES[args.mode](str(args.path), load_files(root, discover_files(root)), client)
    for f in report.findings:
        print(f"{f.file}:{f.line_start}-{f.line_end}  {f.cwe_id:8} {f.confidence:.2f}  {f.title}")
    print(f"stats={report.stats} flags={report.flags} cost=${report.cost_usd:.4f} trace={tracer.path}")
    return 0


if __name__ == "__main__":
    sys.exit(run_cli(main))
