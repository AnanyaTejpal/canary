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
* **Bootstrap 95% CI for F1** resamples *files* (2,000 resamples, seeded). If
  two patterns' intervals overlap heavily, the table says "no measurable
  difference", not "pattern X wins".
* Every results file records the **dataset fingerprint**: a sha256 over code,
  labels and CWE groups. A number without a fingerprint isn't a result.
