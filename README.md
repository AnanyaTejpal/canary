# canary

Which agent patterns earn their complexity, and which survive prompt injection? Built from scratch, benchmarked, and attacked.

Every pattern from Anthropic's "Building effective agents", built from scratch on
the Anthropic SDK, measured against a single well-prompted call on a labeled
vulnerability dataset, then attacked with prompt injections hidden in the code it
reviews.

> **Status: Part 7 of 10.** Core and wrapper (1); baseline, dataset, matcher, metrics (2);
> tools, augmented loop, chaining (3); routing, sectioning, voting (4);
> orchestrator-workers on multi-file repos and evaluator-optimizer (5);
> autonomous agent with iteration, budget and stall limits plus a human checkpoint (6);
> 60-case dataset, eval runner, cost estimator, results tables (7). No results yet.
> Every number in this README will come from scripts in this repo.

## Quickstart

```bash
make install          # venv + pinned deps
make check            # ruff + pytest + label validation (no API key needed; the LLM is mocked)
ant auth login        # or: export ANTHROPIC_API_KEY=...
make smoke            # one real call on Haiku 5.5, well under $0.01, capped at $0.05
make baseline CASE=py-seed-001 MODEL=claude-haiku-5-5   # baseline on one case
make augmented CASE=py-seed-001 MODEL=claude-haiku-5-5  # tool-using loop
make chaining CASE=py-seed-001 MODEL=claude-haiku-5-5   # summarize -> candidates -> analyze -> gate
make routing CASE=py-seed-005 MODEL=claude-haiku-5-5    # classify risk profile, specialist reviewer
make sectioning CASE=py-seed-006 MODEL=claude-haiku-5-5 # one reviewer per vulnerability class
make voting CASE=py-seed-006 MODEL=claude-haiku-5-5     # 3 framings, keep findings with >= 2 votes
make orchestrator CASE=py-repo-001 MODEL=claude-haiku-5-5 # plan from repo map, parallel workers, merge
make evaluator CASE=py-clean-001 MODEL=claude-haiku-5-5  # propose, challenge each finding, revise or drop
make agent CASE=js-repo-001 MODEL=claude-haiku-5-5        # agent plans, reads, records; you approve at the end
make agent CASE=js-repo-001 MODEL=claude-haiku-5-5 AUTO=1 # same, checkpoint auto-approved (non-interactive)
```

### Running the evaluation

```bash
make eval-dry MODEL=claude-opus-5-5          # cost estimate only, no API calls
make eval-smoke                              # 10 cases x 1 run on Haiku 5.5, hard cap $1: checks the plumbing
make eval-dry MODEL=claude-sonnet-5-5 CALIBRATE=latest   # re-estimate from the smoke run's real token counts
make eval MODEL=claude-sonnet-5-5 BUDGET=200 # all 10 patterns x 60 cases x 3 runs
make eval RESUME=latest BUDGET=250           # continue after a budget stop or an API outage
make results README=1                        # tables -> evals/results/<id>/RESULTS.md and the block below
```

The eval prints a cost estimate before spending anything, asks for confirmation,
and stops cleanly at `BUDGET` (default $2). Every finished review is written
immediately, so a stop loses at most the review in flight.

### Dataset

60 cases, 67 labeled vulnerabilities, 30 Python and 30 JavaScript/TypeScript:

| Kind | Python | JS/TS | What it measures |
|---|---|---|---|
| seeded | 14 | 14 | single files with planted, realistic bugs (the honest number) |
| public | 6 | 6 | excerpts of Juice Shop, NodeGoat, PyGoat, DVPWA (likely in training data) |
| clean | 8 | 8 | no bugs, only tricky-but-safe code: false-alarm rate |
| repo | 2 | 2 | multi-file mini-repos where source and sink are in different files |

Labels marked `"labeled_by": "draft (needs review)"` have not had a second
reviewer yet. See [docs/LABELING.md](docs/LABELING.md) for the process.

## Layout

```
config/models.toml        model ids, request defaults, budget, price table (with source + date)
src/secure_review/
  schema.py               Finding / ReviewOutput / Report + API JSON schema
  llm.py                  SDK wrapper: cost, latency, budget guard, refusals, structured output
  trace.py                JSONL trace per run, secret redaction
  config.py               settings loader (file < env < CLI)
  prompts.py              shared reviewer prompt, line numbering, <file> delimiting
  baseline.py             single-call reviewer (the bar every pattern must clear)
  evaluation/             dataset loader + validator, finding matcher, metrics
  tools.py                read-only sandboxed tools: list_files, read_file, lookup_cwe
  gate.py                 deterministic finding gate (file, EOF, empty range, confidence, dedupe)
  patterns/augmented.py   hand-written tool loop with iteration cap
  patterns/chaining.py    3-step chain with gates and early exit
  patterns/routing.py     risk-profile classifier (cheap model) -> specialist prompt, cheap model for easy files
  patterns/parallel.py    sectioning (8 vulnerability classes) and voting (N framings, threshold)
  patterns/orchestrator.py  repo map -> planner -> parallel workers -> merge
  patterns/evaluator.py   generator proposes, evaluator confirms / revises / rejects each finding
  patterns/agent.py       model-driven loop: plan, read, record/retract, finish -> human checkpoint -> gate
data/cwe_summaries.json   local CWE catalogue for lookup_cwe (own summaries)
  patterns/ defense/ langgraph_port/   (Parts 2 to 9)
evals/datasets/code/      reviewed code, one dir per case (no answers in here)
evals/datasets/labels/    ground truth JSON per case
evals/validate_labels.py  schema + line + anchor + leak checks
evals/run_evals.py        eval runner: estimate, run, resume (src/secure_review/evaluation/runner.py)
evals/report.py           results tables and README block from records (evaluation/report.py)
evals/results/<id>/       manifest.json, records.jsonl, RESULTS.md, summary.json per eval
docs/architecture.md      design and the decisions behind it
docs/SCOPE.md             scope critique, licences, cost estimate
docs/LABELING.md          how to label without leaking answers
docs/EVALUATION.md        matching rule and metric definitions
```

## Results

<!-- results:start -->
_No results yet. This block is written by `python evals/report.py <eval-id> --update-readme` from a full (non-sample) eval; nothing here is typed by hand._
<!-- results:end -->

## Licence

MIT for this repository's own code. Third-party dataset files keep their own
licences; see `evals/datasets/ATTRIBUTION.md` (Part 2).
