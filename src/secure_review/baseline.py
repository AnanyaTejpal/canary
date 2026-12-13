"""Baseline reviewer: ONE well-prompted call with structured output.

Every pattern is measured against this. It gets the same system prompt, the
same line-numbered input and the same output schema as the patterns, so a
pattern can only win through its structure.

For a multi-file case the baseline puts every file in the single call. That is
the fair comparison for the orchestrator: same information, no decomposition.

Usage:
    python -m secure_review.baseline evals/datasets/code/py-seed-001
    python -m secure_review.baseline path/to/file.py --model claude-haiku-5-5
"""

from __future__ import annotations

import argparse
import sys
import time
from pathlib import Path

from secure_review.config import Settings, load_settings
from secure_review.llm import LLMClient, RefusalError, TruncatedOutputError
from secure_review.prompts import LANGUAGE_BY_SUFFIX, REVIEWER_SYSTEM, render_files
from secure_review.schema import Report, SchemaValidationError
from secure_review.trace import Tracer, new_run_id

PATTERN = "baseline"
# A single request should not silently carry a huge repo; larger inputs belong to
# the orchestrator. ~400 KB of code is ~130K tokens, well inside the context window.
MAX_INPUT_CHARS = 400_000


class InputTooLargeError(ValueError):
    pass


def load_files(root: Path, rel_paths: list[str]) -> dict[str, str]:
    files = {rel: (root / rel).read_text(encoding="utf-8") for rel in rel_paths}
    total = sum(len(t) for t in files.values())
    if total > MAX_INPUT_CHARS:
        raise InputTooLargeError(f"{total} chars > {MAX_INPUT_CHARS}; use the orchestrator pattern")
    return files


def discover_files(root: Path) -> list[str]:
    return sorted(str(p.relative_to(root)) for p in root.rglob("*") if p.is_file() and p.suffix in LANGUAGE_BY_SUFFIX)


def call_cost_since(tracer: Tracer, start_idx: int) -> float:
    """Cost of every call logged since start_idx, including calls that ended in
    a refusal or invalid output (those are billed too)."""
    return sum(e["cost_usd"] for e in tracer.events[start_idx:] if e["kind"] == "llm_call")


def review(
    target: str,
    files: dict[str, str],
    client: LLMClient,
    *,
    model: str | None = None,
) -> Report:
    """Review ``files`` (repo-relative path -> content). Model-behaviour failures
    (refusal, invalid schema, truncation) become flags on an empty report so the
    harness counts them; budget and API errors propagate and stop the run."""
    model = model or client.settings.default_model
    start_idx = len(client.tracer.events)
    t0 = time.perf_counter()
    user = f"Review the following {len(files)} file(s) for security vulnerabilities.\n\n{render_files(files)}"
    client.tracer.log("step", pattern=PATTERN, name="review", target=target, files=list(files))
    flags: list[str] = []
    findings = []
    try:
        out, _ = client.review(step="baseline.review", system=REVIEWER_SYSTEM, user=user, model=model)
        findings = out.findings
    except RefusalError as exc:
        flags.append(f"refusal:{exc.category}")
    except SchemaValidationError:
        flags.append("schema_invalid")
    except TruncatedOutputError:
        flags.append("truncated")

    report = Report(
        run_id=client.tracer.run_id,
        pattern=PATTERN,
        model=model,
        target=target,
        findings=findings,
        flags=flags,
        cost_usd=call_cost_since(client.tracer, start_idx),
        latency_s=time.perf_counter() - t0,
    )
    client.tracer.log(
        "report", pattern=PATTERN, target=target, n_findings=len(findings), flags=flags, cost_usd=report.cost_usd
    )
    return report


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Single-call baseline reviewer")
    ap.add_argument("path", type=Path, help="a source file or a directory")
    ap.add_argument("--model", default=None)
    ap.add_argument("--budget", type=float, default=None, help="USD cap for this run")
    args = ap.parse_args(argv)

    settings: Settings = load_settings(model=args.model, budget_usd=args.budget)
    path: Path = args.path.resolve()
    if path.is_file():
        root, rels = path.parent, [path.name]
    else:
        root, rels = path, discover_files(path)
    if not rels:
        print(f"no source files under {path}", file=sys.stderr)
        return 2

    tracer = Tracer(new_run_id(PATTERN), settings.trace_dir)
    client = LLMClient(settings, tracer=tracer)
    try:
        report = review(str(args.path), load_files(root, rels), client)
    except TypeError as exc:  # the SDK raises this when no credential is configured
        if "authentication" not in str(exc).lower():
            raise
        print("No credentials found. Run `ant auth login` or set ANTHROPIC_API_KEY.", file=sys.stderr)
        return 2

    for f in report.findings:
        print(f"{f.file}:{f.line_start}-{f.line_end}  {f.cwe_id:8} {f.severity.value:8} {f.confidence:.2f}  {f.title}")
    if not report.findings:
        print("no findings")
    if report.flags:
        print(f"flags: {report.flags}")
    print(f"cost=${report.cost_usd:.4f} latency={report.latency_s:.2f}s trace={tracer.path}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
