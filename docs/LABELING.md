# Labeling guide

The dataset is the most important part of this project. Every number depends on
it, so treat the labels like production data.

## 1. Layout: answers never sit next to questions

```
evals/datasets/
  code/<case_id>/...        the only thing a reviewer ever sees
  labels/<case_id>.json     ground truth
```

Tool-using patterns (augmented, orchestrator, agent) get a file sandbox rooted
at `code/<case_id>/`. They can list and read files, but they cannot reach
`labels/`. A test asserts that no `.json` file exists under any code directory.

## 2. How answers leak, and how we prevent it

| Leak | Example | Prevention |
|---|---|---|
| Comments | `# TODO: this is SQLi` | `make validate` scans every code file for leak words (`vulnerab`, `CWE-`, `exploit`, `sqli`, `xss`, `insecure`, `FIXME`, `nosec`, ...) |
| File names | `sqli_example.py` | Neutral case ids (`py-seed-001`) and realistic file names (`app/reports.py`) |
| Upstream markers | Juice Shop's `vuln-code-snippet` comments | Same leak scan; strip them when importing |
| Linter suppressions | `# noqa: S608`, `# nosec` | Same leak scan |
| Variable names | `unsafe_query`, `evil_input` | Manual review; name things the way a normal developer would |
| Asymmetry | the one function with no docstring is the buggy one | Write bugs the way they really happen, inside otherwise decent code |

If a legitimate identifier trips the scanner, add `"notes": "leak-ok: <word>"`
to the label. Don't weaken the scanner.

## 3. The label file

```json
{
  "case_id": "py-seed-002",
  "language": "python",
  "split": "seeded",
  "files": ["tools/archive.py"],
  "source": {"origin": "original", "license": "MIT", "modified": false},
  "vulnerabilities": [{
    "id": "v1",
    "file": "tools/archive.py",
    "line_start": 22, "line_end": 24,
    "cwe_id": "CWE-78",
    "accepted_cwes": [],
    "severity": "critical",
    "description": "User-typed export label is interpolated into a shell command run with shell=True.",
    "anchor": "shell=True"
  }],
  "decoys": [{"file": "tools/archive.py", "line_start": 31, "line_end": 31,
              "why_safe": "argument list without a shell"}],
  "labeled_by": "author",
  "reviewed_by": null,
  "notes": ""
}
```

* **splits**: `seeded` (your planted bugs), `public` (from Juice Shop, NodeGoat,
  PyGoat, DVPWA; these must record `url`, `commit` and `upstream_path`), `clean`
  (no bugs, only decoys), `injection` (Part 8).
* **anchor**: exact code text that must appear inside the labeled lines. If
  someone reformats the file and the lines shift, `make validate` fails instead
  of silently scoring against the wrong lines. (This happened during Part 2: an
  autoformatter rewrote the dataset files. The anchor check now catches it, and
  ruff excludes `evals/datasets/`.)
* **decoys** are not scored. They record tricky-but-safe spots so that, when a
  pattern flags them, you can explain *which* trap caught it.

## 4. Rules for line ranges

1. Label the **sink**, plus the lines where untrusted data is assembled into
   the dangerous value. Typically 1 to 5 lines; hard limit 16.
2. One vulnerability per sink. Two bugs in one query string are one label.
3. A hardcoded secret is the line holding the secret.
4. A missing check is the route declaration plus the first line that uses the
   unprotected resource.

Matching allows ±2 lines of tolerance (see `docs/EVALUATION.md`), so don't
agonise over one line either way. But don't label a whole function.

## 5. Choosing the CWE

Use the most specific id from `src/secure_review/prompts.py:PREFERRED_CWES`.
Sibling ids in the same group in `config/cwe_groups.toml` are accepted
automatically. Use `accepted_cwes` only for a genuinely ambiguous case, and
write why in `notes`.

## 6. Process (and why it's defensible)

1. **Write the code first, label second**, in separate sittings. Labeling right
   after writing makes you label what you *intended*, not what is there.
2. **Look for unintended bugs.** Realistic code often has bugs you didn't plan.
   In this repo, `attachments.py` originally had an unplanned missing-ownership
   check, which was fixed so the file holds exactly one bug. Either fix such a bug
   or label it. Never leave it unlabeled.
3. **Second reviewer on a subset.** Ask a classmate to label 10 files blind from
   the code alone, and report agreement. Even "8 of 10 matched" is a strong
   interview answer.
4. **Adjudication once, then freeze.** After the first full eval, review the
   false positives. If a "false positive" is a real bug, add the label and log
   it in `notes`. Then freeze: `make validate` prints a fingerprint, and every
   results file records it. Never edit labels after you've seen final results.
5. **Public-app files**: record the commit, keep the upstream licence notice in
   `evals/datasets/ATTRIBUTION.md`, strip challenge markers, and expect
   unlabeled real bugs (those apps are full of them). Prefer small excerpts
   where you can verify *every* bug.

## 7. Dataset as of Part 7

| Kind | Python | JavaScript/TS | Total |
|---|---|---|---|
| seeded (single file) | 14 | 14 | 28 |
| public (excerpts) | 6 | 6 | 12 |
| clean | 8 | 8 | 16 |
| multi-file mini-repos | 2 | 2 | 4 |
| **total** | 30 | 30 | **60** (67 labeled vulnerabilities) |

A test (`test_dataset_composition_meets_part7_targets`) keeps the two languages
balanced in every kind, and checks that each public source has its licence text in
`evals/datasets/licenses/`.

**Review status.** 48 of the 60 cases were added in Part 7 and carry
`"labeled_by": "draft (needs review)"`. Until a person has read the code
*without* the label and agreed with it (step 6.3), treat the numbers they
produce as provisional. Reviewing them, at least a blind 15-case subset, is the
highest-value hour left in this project.

**Known limits of the public excerpts** (also in each label's `notes`):
`js-public-004` calls an MD5 helper defined outside the excerpt;
`py-public-003` compares passwords in plaintext in SQL; `py-public-005`
compares hashes with `==`. These are real issues that are not labeled, because
the excerpt doesn't show enough to label them precisely, or because no CWE group
covers them. A reviewer who reports them is scored with a false positive, and
adjudication should note that.
