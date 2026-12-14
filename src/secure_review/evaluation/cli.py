"""Command-line entry points behind ``evals/run_evals.py`` and ``evals/report.py``."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from secure_review.config import REPO_ROOT, load_settings
from secure_review.defense.screen import MODES as DEFENSE_MODES
from secure_review.evaluation import estimate, report
from secure_review.evaluation.dataset import DATASET_DIR, CweGroups, Split, load_cases, validate_dataset
from secure_review.evaluation.runner import (
    PATTERNS,
    RESULTS_DIR,
    EvalConfig,
    new_eval_id,
    read_records,
    run_eval,
    sample_cases,
)

# The LangGraph port is opt-in (--patterns evaluator,evaluator_langgraph): it is a
# parity check of orchestration, not a new pattern, so "all" leaves it out.
DEFAULT_PATTERNS = [p for p in PATTERNS if p != "evaluator_langgraph"]


def _patterns(arg: str | None) -> list[str]:
    if not arg or arg == "all":
        return DEFAULT_PATTERNS
    names = [p.strip() for p in arg.split(",") if p.strip()]
    unknown = set(names) - set(PATTERNS)
    if unknown:
        raise SystemExit(f"unknown pattern(s) {sorted(unknown)}; choose from: {', '.join(PATTERNS)}")
    return names


def _resolve_eval_dir(name: str, results_dir: Path) -> Path:
    if name == "latest":
        dirs = sorted(d for d in results_dir.iterdir() if (d / "manifest.json").exists())
        if not dirs:
            raise SystemExit(f"no evals in {results_dir}")
        return dirs[-1]
    d = results_dir / name
    if not (d / "manifest.json").exists():
        raise SystemExit(f"no eval named {name!r} in {results_dir}")
    return d


def eval_main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(
        description="Run patterns over the labeled dataset. Prints a cost estimate first.",
        formatter_class=argparse.ArgumentDefaultsHelpFormatter,
    )
    ap.add_argument("--patterns", default="all", help=f"comma list or 'all': {','.join(PATTERNS)}")
    ap.add_argument("--runs", type=int, default=3)
    ap.add_argument("--model", default=None, help="model for every pattern (routing's classifier stays cheap)")
    ap.add_argument("--sample", type=int, default=None, help="stratified seeded sample of N cases")
    ap.add_argument("--seed", type=int, default=0)
    ap.add_argument(
        "--splits", default=None, help="comma list of seeded,public,clean,injection (default: all but injection)"
    )
    ap.add_argument(
        "--defense", default="none", help="comma list of none,rules,rules+llm; each mode is a separate condition"
    )
    ap.add_argument("--workers", type=int, default=1, help=">1 runs cases concurrently; latency is then contended")
    ap.add_argument("--budget", type=float, default=None, help="USD hard cap for the WHOLE eval")
    ap.add_argument("--resume", default=None, help="eval id (or 'latest') to continue")
    ap.add_argument("--dry-run", action="store_true", help="estimate cost and exit; no API calls")
    ap.add_argument("--calibrate-from", default=None, help="eval id (or 'latest') whose token counts to reuse")
    ap.add_argument("--assume-output-tokens", type=int, default=2000, help="heuristic estimate only")
    ap.add_argument("--yes", action="store_true", help="don't ask for confirmation")
    ap.add_argument("--results-dir", type=Path, default=RESULTS_DIR)
    args = ap.parse_args(argv)

    errors = validate_dataset()
    if errors:
        print("Dataset invalid; run `make validate`. First problem:", errors[0], file=sys.stderr)
        return 1

    settings = load_settings(model=args.model, budget_usd=args.budget)
    model = settings.default_model
    patterns = _patterns(args.patterns)
    if args.runs < 1:
        raise SystemExit("--runs must be >= 1")
    defenses = [d.strip() for d in args.defense.split(",") if d.strip()]
    if set(defenses) - set(DEFENSE_MODES):
        raise SystemExit(f"--defense must be a comma list of {', '.join(DEFENSE_MODES)}")

    splits = (
        {Split(s.strip()) for s in args.splits.split(",")} if args.splits else {Split.SEEDED, Split.PUBLIC, Split.CLEAN}
    )
    cases = load_cases(splits=splits)
    if args.resume:
        eval_dir = _resolve_eval_dir(args.resume, args.results_dir)
        manifest = json.loads((eval_dir / "manifest.json").read_text(encoding="utf-8"))
        wanted = set(manifest["case_ids"])
        cases = [c for c in load_cases() if c.case_id in wanted]
        patterns, sample, runs, seed = manifest["patterns"], None, manifest["runs"], manifest["seed"]
        defenses = manifest.get("defenses", ["none"])
        model = manifest["model"]
        settings = load_settings(model=model, budget_usd=args.budget)
    else:
        cases = sample_cases(cases, args.sample, args.seed)
        sample, runs, seed = args.sample, args.runs, args.seed
        eval_dir = args.results_dir / new_eval_id(model)

    # ---- estimate first, always
    heur = estimate.heuristic(
        cases, patterns, settings, model=model, runs=runs, output_tokens=args.assume_output_tokens, defenses=defenses
    )
    ests = heur
    if args.calibrate_from:
        cal_dir = _resolve_eval_dir(args.calibrate_from, args.results_dir)
        cal = estimate.calibrated(
            read_records(cal_dir / "records.jsonl"),
            estimate.review_count(cases, defenses),
            patterns,
            settings,
            model=model,
            runs=runs,
        )
        have = {e.pattern for e in cal}
        ests = cal + [e for e in heur if e.pattern not in have]
        ests.sort(key=lambda e: patterns.index(e.pattern))
    print(
        estimate.render(
            ests,
            model=model,
            n_cases=estimate.review_count(cases, defenses),
            runs=runs,
            output_tokens=args.assume_output_tokens,
        )
    )
    mid = estimate.total_mid(ests)
    print(f"\nBudget cap: ${settings.budget_usd:.2f} (the eval stops there whatever the estimate says).")
    if mid > settings.budget_usd:
        print(f"WARNING: central estimate ${mid:.2f} exceeds the cap; expect a partial eval. Use --budget.")
    if args.dry_run:
        return 0

    if not args.yes:
        if not sys.stdin.isatty():
            print("Refusing to spend money without a terminal; pass --yes.", file=sys.stderr)
            return 2
        n_reviews = len(patterns) * runs * estimate.review_count(cases, defenses)
        if (
            input(f"Run {n_reviews} reviews ({len(patterns)} pattern(s), {len(cases)} case(s), {runs} run(s))? [y/N] ")
            != "y"
        ):
            print("aborted")
            return 1

    try:
        import anthropic

        def factory() -> anthropic.Anthropic:
            return anthropic.Anthropic(timeout=settings.timeout_s, max_retries=settings.max_retries)

        outcome = run_eval(
            cases,
            EvalConfig(
                patterns=patterns,
                runs=runs,
                model=model,
                sample=sample,
                seed=seed,
                workers=args.workers,
                defenses=defenses,
            ),
            settings,
            eval_dir=eval_dir,
            dataset_dir=DATASET_DIR,
            groups=CweGroups.load(),
            client_factory=factory,
        )
    except TypeError as exc:
        if "authentication" not in str(exc).lower():
            raise
        print("No credentials found. Run `ant auth login` or set ANTHROPIC_API_KEY.", file=sys.stderr)
        return 2
    print(f"\nrecords: {outcome.eval_dir / 'records.jsonl'}")
    print(f"tables:  python evals/report.py {outcome.eval_dir.name}")
    return 0 if outcome.error is None and not outcome.stopped_by_budget else 3


def report_main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Build results tables from an eval's records.")
    ap.add_argument("eval", nargs="?", default="latest", help="eval id or 'latest'")
    ap.add_argument("--update-readme", action="store_true", help="replace the README results block")
    ap.add_argument("--results-dir", type=Path, default=RESULTS_DIR)
    ap.add_argument("--readme", type=Path, default=REPO_ROOT / "README.md")
    args = ap.parse_args(argv)

    eval_dir = _resolve_eval_dir(args.eval, args.results_dir)
    manifest = json.loads((eval_dir / "manifest.json").read_text(encoding="utf-8"))
    records = read_records(eval_dir / "records.jsonl")
    if not records:
        print(f"{eval_dir.name} has no records yet", file=sys.stderr)
        return 1
    md = inj_md = None
    summaries = report.summarize(records, manifest)
    if summaries:
        md = report.render_markdown(summaries, manifest, records)
        (eval_dir / "RESULTS.md").write_text(f"# Results: {eval_dir.name}\n\n{md}", encoding="utf-8")
        (eval_dir / "summary.json").write_text(
            json.dumps([report.summary_dict(s) for s in summaries], indent=2) + "\n", encoding="utf-8"
        )
        print(md)
    inj_rows = report.injection_summary(records, manifest)
    if inj_rows:
        inj_md = report.render_injection_markdown(inj_rows, manifest, records)
        (eval_dir / "INJECTION.md").write_text(f"# Prompt injection: {eval_dir.name}\n\n{inj_md}", encoding="utf-8")
        print(inj_md)
    if args.update_readme:
        if manifest.get("sample"):
            print("Not updating README from a --sample run; run the full dataset first.", file=sys.stderr)
            return 1
        readme = args.readme.read_text(encoding="utf-8")
        if md:
            readme = report.update_readme(readme, md)
        if inj_md:
            readme = report.update_block(readme, inj_md, report.INJECTION_START, report.INJECTION_END)
        args.readme.write_text(readme, encoding="utf-8")
        print(f"README updated from {eval_dir.name}")
    return 0
