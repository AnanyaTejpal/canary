# How results are scored

Code: `src/secure_review/evaluation/matching.py` and `metrics.py`. If this page
and the code disagree, the code is right and this page is the bug.

## Matching a finding to a label

A predicted finding **P** matches a labeled vulnerability **G** only if all three hold:

1. **Same file.** Both are repo-relative POSIX paths after normalisation. A label for a
   bug that spans files may list extra acceptable locations in `also_at` (for example, the
   route where tainted input enters); matching any one of them counts, and still only once.
2. **Compatible CWE.** One of:
   * P's CWE equals G's CWE,
   * P's CWE is listed in G's `accepted_cwes`, or
   * both CWEs are in the same group in `config/cwe_groups.toml` (for example, CWE-77 and CWE-78).
3. **Lines overlap, within tolerance.** `[P.start − 2, P.end + 2]` intersects `[G.start, G.end]`.

Matching is **one-to-one and maximal**. We compute a maximum bipartite matching
(Kuhn's algorithm), so the TP count never depends on output order. Greedy
first-come matching can under-count; there is a unit test for exactly that case.

| Outcome | Meaning |
|---|---|
| TP | matched pair |
| FP | unmatched prediction, *including duplicates* of an already-found bug |
| FN | unmatched label |
| duplicates | FPs that would have matched an already-matched label (reported separately) |

What matching ignores: severity and confidence. Both are reported but not scored.

### Why these choices (interview answers)

* **Why CWE groups?** Without them, a correct CWE-77 report against a CWE-78
  label counts as one FP plus one FN. That penalises the model for taxonomy
  pedantry, not for missing the bug. The groups are narrow, the same for every
  pattern, and hashed into results.
* **Why ±2 lines?** A two-line bug ("build string", "execute it") gets pointed
  at either line. A larger tolerance would let a finding on the wrong
  function match.
* **Why do duplicates count as FPs?** A human triaging the report pays for each one.
  Sectioning and voting can inflate duplicates, so that cost should show up.

## Metrics

* **Precision, recall and F1 are micro-averaged** over all files in a run.
* **Undefined is not zero.** With no predictions, precision is `None`. With no
  labels (a clean-only subset), recall is `None`. Tables print `n/a`.
* **Clean-file FP rate** is the share of clean files with at least one finding.
* **Cost per file** includes refused and invalid calls, because they were billed.
* **Latency p50/p95** is per-file wall clock, using linear interpolation.
* **Error files** are files whose report carries a flag (refusal, schema_invalid,
  truncated). They count as zero findings *and* are reported, never hidden.

## Repeats and uncertainty

* Each pattern runs 3 times. Tables show **mean ± sample std** across runs.
* **Bootstrap 95% CI for F1** resamples *cases* (2,000 resamples, seeded); a
  case contributes its TP/FP/FN summed over all runs.
* **ΔF1 vs baseline** is a *paired* bootstrap: resample cases, recompute both
  patterns' F1 on the same resample, take the difference. Pairing removes case
  difficulty from the comparison, which makes it far more sensitive than
  comparing two separate intervals. The verdict column says "better" or
  "worse" only when the 95% interval excludes 0, otherwise "no measurable
  difference".
* Every results file records the **dataset fingerprint**: a sha256 over code,
  labels and CWE groups. A number without a fingerprint isn't a result.

## The eval harness (Part 7)

`evals/run_evals.py` (logic in `src/secure_review/evaluation/runner.py`):

* **One record per (pattern, case, run)**, appended to `records.jsonl` as soon
  as the review finishes. The record holds TP/FP/FN, cost, latency, token
  usage, flags, pattern stats and the false positives themselves (for
  adjudication).
* **One budget for the whole eval.** All reviews share one `BudgetGuard`. At the
  cap the eval stops cleanly and prints how to resume.
* **Errors stop the eval; they are never recorded as zeros.** A refusal or bad
  JSON is a *model* outcome and becomes a flag on the record. An API outage
  after the SDK's retries, or a bug, stops the run (`--resume` continues).
* **Resume is refused if the labels changed** (fingerprint mismatch): one
  table, one label set.
* **`--sample N`** is stratified by kind (seeded, public, clean, repo) and seeded,
  so a 10-case smoke run still contains clean files and a repo. The README
  block is never written from a sample run.
* **`baseline_gated`** is an ablation row: the baseline plus the same
  deterministic gate that chaining, evaluator and agent end with. If chaining
  beats the baseline but not `baseline_gated`, the gain is the gate's, not the
  chain's.
* **Latency** is measured with `--workers 1` (default). Higher worker counts
  finish sooner, but latencies then include contention and rate limiting.

### Cost estimate

`--dry-run` prints an estimate per pattern and makes no API calls.

* **Heuristic mode** builds each pattern's call plan from the real prompts and
  case files (~3 chars/token). Output tokens, which include adaptive thinking,
  are unknown before running, so it prints a low/mid/high band (×0.5/×1/×2 of
  `--assume-output-tokens`, default 2,000). No caching is assumed.
* **Calibrated mode** (`--calibrate-from <eval>`) reuses the token counts
  recorded in an earlier eval, priced at the target model. Calibrating Opus
  from a Haiku run is a rough guide, because models think different amounts.
* Whatever the estimate says, `--budget` is the hard stop.

