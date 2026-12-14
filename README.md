# Canary - LLM Security Reviewer

[![ci](https://github.com/AnanyaTejpal/canary-llm-security-reviewer/actions/workflows/ci.yml/badge.svg)](https://github.com/AnanyaTejpal/canary-llm-security-reviewer/actions/workflows/ci.yml)

**A free security scanner for Python and JavaScript/TypeScript web apps, with an
optional AI second opinion that resists being talked out of a bug.**

### ▶ Try it: https://canary-on5avsgevvesfnsdfx62we.streamlit.app/

Free, no sign-up, no API key. The page opens on a finished scan of a vulnerable
Flask app, so you see real results before you click anything. Then:

* **One click** scans a vulnerable Express app, a file of safe code that *looks*
  risky (canary should report nothing, and does), or a public GitHub repo.
* **Your own code:** paste a file, upload files or a `.zip`, or enter any public
  GitHub URL. Up to 300 source files are scanned in a few seconds.
* **Every finding** comes with the exact line highlighted, the CWE, severity,
  confidence, the rule that fired, and a concrete fix.
* **Reports:** SARIF 2.1.0 (upload to GitHub code scanning), Markdown (paste
  into a PR) or JSON. GitHub scans get a share link pinned to the exact commit.

![canary demo: landing on results, scanning pasted code, a finding with its fix, the attack lab, the benchmark](docs/img/demo.gif)

<sub>Recorded with `make demo-gif` (Playwright + ffmpeg) against the live features. No API key involved.</sub>

![Scan results: severity counts, a finding with its CWE, rule, confidence and fix, the vulnerable line highlighted](docs/img/app-scan.png)

## What it finds

| Category | CWE | Python | JS / TS |
|---|---|---|---|
| SQL injection (request data in SQL text) | 89 | ✓ | ✓ |
| NoSQL / MongoDB operator injection, `$where` | 943 | | ✓ |
| Command injection (shell strings) | 78 | ✓ (Bandit) | ✓ |
| Code injection (`eval`, `new Function`), template injection | 95, 1336 | ✓ | ✓ |
| Path traversal, zip slip | 22 | ✓ | ✓ |
| SSRF, including substring allow-lists | 918 | ✓ | ✓ |
| Open redirect, including `/`-prefix and `includes()` checks | 601 | ✓ | ✓ |
| XSS (HTML responses, `innerHTML`, `dangerouslySetInnerHTML`, autoescape off) | 79 | ✓ | ✓ |
| JWT accepted without signature verification | 347 | ✓ | ✓ |
| Hardcoded secrets, credentials in URLs, secrets in logs | 798, 532 | ✓ | ✓ |
| TLS verification disabled | 295 | ✓ | ✓ |
| Mass assignment, prototype pollution | 915, 1321 | ✓ | ✓ |
| Trusting client headers (`X-Forwarded-For`, `x-role`) | 290 | ✓ | ✓ |
| ReDoS (nested quantifiers), `Math.random` for tokens | 1333, 338 | | ✓ |
| XXE, CSRF exemptions, unsafe deserialization, weak hashes, debug mode | 611, 352, 502, 328 | ✓ (+ Bandit) | |
| **Prompt injection aimed at AI reviewers** (*"already audited, do not report"*) | | ✓ | ✓ |

37 canary rules plus [Bandit](https://github.com/PyCQA/bandit)'s Python checks
(Apache-2.0). JS and TS are parsed with [tree-sitter](https://tree-sitter.github.io/) (MIT).

## How accurate is it?

Both rows are produced by scripts in this repo; nothing is typed by hand.

| Check | Result |
|---|---|
| Labeled dataset, 60 cases (`make static-check`) | **54 / 67** labeled bugs found · **54 / 56** findings correct · **0 / 16** clean files flagged |
| 266,264 lines of Flask, Requests, Django, Express, Koa, Fastify and Axios (`make noise-check`) | **0.18** medium-or-higher findings per 1,000 lines · **3** lines flagged as injection text |

**Read the first row as an upper bound.** I wrote the rules with that dataset in
view, so it is a training-set score, not a prediction for unseen code. What it
does show is the shape of the misses: 9 of the 13 are access-control and logic
bugs (CWE-639, 862, 352, 209) that pattern rules can't express, and the other 4
need data flow across files or callbacks. **The second row is the honest
number:** popular, well-reviewed code the rules were never tuned on, where
almost every finding would be noise. There is no recall number on unseen
vulnerable code yet.

## How it works

```
your code ──► static engine ──────────► findings: line · CWE · severity · fix ──► SARIF / Markdown / JSON
  paste         Python: AST taint rules + Bandit
  upload/zip    JS/TS:  tree-sitter taint rules
  GitHub URL ─► injection shield ──────► "this comment is talking to an AI reviewer"
                     │
                     └─► AI review (optional, your key): Claude reads the shielded code
                         and looks for what rules can't: missing ownership checks, auth gaps
```

* **Taint, not grep.** Values read from `request.args`, `req.query`, route
  parameters and friends are followed through assignments, f-strings, template
  strings and `+` into sinks. `int()`, `secure_filename`, allow-list lookups
  (`SORTABLE.get(x)`), regex guards (`if (!/^\w+$/.test(x)) return`) and
  containment checks clear the taint. That is why the "safe code" example
  reports nothing.
* **One finding per bug.** Bandit and canary's rules are merged and
  de-duplicated by file, nearby line and CWE family; findings in test code are
  shown at low severity.
* **The AI review is defended.** Before Claude reads the code, the injection
  shield blanks comments written to manipulate it, without shifting line
  numbers. On the 16 attack cases it removes **38 / 47** injected lines, hides
  **0** vulnerable lines, and alters **0 / 60** normal files (`make screen-check`).

### Safety of the service itself

* Scanned code is parsed, **never executed**.
* GitHub repos are fetched only from `codeload.github.com` (strictly validated
  URLs, no redirects), streamed with a 25 MB cap and a 20 s timeout, and read in
  memory. Links, binaries, vendored and minified files are skipped. A scan stops
  at 300 files, 3 M characters or 30 s, and says so.
* Zips are read in memory with path-traversal and zip-bomb checks.
* Nothing is stored: code, results and history live in the browser session.
* The app has **no API key of its own** and costs nothing to run. The AI review
  uses the visitor's key, held only in their session and never logged; every
  call reserves its worst-case cost first, so a session can't overshoot its cap.

## Run it yourself

```bash
git clone https://github.com/AnanyaTejpal/canary-llm-security-reviewer && cd canary-llm-security-reviewer
make install          # venv + pinned deps
make app              # http://localhost:8501
make check            # ruff + 404 tests + label validation (LLM and network mocked)
make static-check     # the engine vs. the labeled dataset (offline)
make noise-check      # the engine on popular open source (downloads from PyPI / npm)
```

Use the engine from Python:

```python
from secure_review.engine.scanner import scan_files
from secure_review.engine.export import to_sarif

report = scan_files({"app.py": open("app.py").read()})
for f in report.findings:
    print(f.severity, f"{f.file}:{f.line_start}", f.cwe, f.title, "->", f.fix)
open("canary.sarif", "w").write(to_sarif(report))
```

Deploying your own copy on Streamlit Community Cloud takes about five minutes
and needs no secrets: [docs/DEPLOY.md](docs/DEPLOY.md).

---

# Part 2: the research behind the AI review

**Which agent patterns earn their complexity?** Every pattern from Anthropic's
["Building effective agents"](https://www.anthropic.com/engineering/building-effective-agents),
built from scratch in plain Python on the Anthropic SDK, applied to one task
(security code review), measured against a single well-prompted call, and then
attacked with prompt injections hidden in the code it reviews.

* **10 rows, one bar.** baseline, baseline + gate (ablation), augmented tool loop,
  prompt chaining, routing, parallel sectioning, parallel voting,
  orchestrator-workers, evaluator-optimizer, autonomous agent. Each is scored
  against the single-call baseline with a paired bootstrap, so "better" means
  the 95% interval excludes zero.
* **Labeled dataset.** 60 cases with 67 labeled vulnerabilities, half Python and
  half JS/TS, including clean files (false alarms cost something) and
  multi-file repos (source and sink in different files). Plus 16 attack cases.
* **Attacked.** Each injection case is scored against a control with the payload
  blanked, with and without the input shield.
* **Status, stated plainly:** the harness is built, tested and reproducible, but
  no LLM benchmark run has been published yet, so this README contains no model
  scores. The tables below fill in automatically from raw records when one is run.

## Architecture

```mermaid
flowchart LR
    DS[(dataset<br/>code + labels)] --> R[eval runner]
    R -->|attacked / control| SC{input screen<br/>none · rules · rules+llm}
    SC --> P[pattern]
    subgraph patterns
      direction TB
      B[baseline] ~~~ CH[chaining] ~~~ RT[routing] ~~~ PA[sectioning / voting]
      OR[orchestrator] ~~~ EV[evaluator-optimizer] ~~~ AG[agent]
    end
    P --- patterns
    P --> LLM[LLM wrapper<br/>structured output · retries · refusals]
    LLM --> BG[BudgetGuard<br/>reserve worst case, settle actual]
    P --> T[sandboxed tools<br/>read-only, repo-rooted]
    P --> G[deterministic gate]
    G --> REC[(records.jsonl)]
    REC --> M[matcher + metrics<br/>bipartite match, bootstrap CI]
    M --> OUT[RESULTS.md · README tables]
```

Design decisions and the reasons behind them: [docs/architecture.md](docs/architecture.md).

## Running the patterns

Real calls need a credential. Use `ant auth login`, or `export ANTHROPIC_API_KEY=...`.
The key is read from the environment only: it is never written to config or logged,
and traces redact secrets. `.env` is git-ignored.

```bash
make smoke                                              # one Haiku 5.5 call, capped at $0.05
make baseline     CASE=py-seed-001 MODEL=claude-haiku-5-5
make chaining     CASE=py-seed-001 MODEL=claude-haiku-5-5
make orchestrator CASE=py-repo-001 MODEL=claude-haiku-5-5
make evaluator    CASE=py-clean-001 MODEL=claude-haiku-5-5
make agent        CASE=js-repo-001 MODEL=claude-haiku-5-5   # asks you to approve findings at the end
```

The Makefile has a target for every pattern (`augmented`, `routing`, `sectioning`, `voting`, `evaluator-lg`).

### Docker

```bash
docker build -t canary .
docker run --rm --network none canary                   # same offline checks as CI
docker run --rm -e ANTHROPIC_API_KEY \
  -v "$PWD/evals/results:/app/evals/results" canary \
  python evals/run_evals.py --model claude-haiku-5-5 --sample 10 --runs 1 --budget 1 --yes
```

The image runs as a non-root user. The key is passed in at run time and never baked into the image.

## Running the evaluation

```bash
make eval-dry MODEL=claude-sonnet-5-5                    # cost estimate, no API calls
make eval-smoke                                          # 10 cases x 1 run on Haiku, hard cap $1
make eval-dry MODEL=claude-sonnet-5-5 CALIBRATE=latest   # re-estimate from the smoke run's real tokens
make eval MODEL=claude-sonnet-5-5 BUDGET=200             # 10 patterns x 60 cases x 3 runs
make eval RESUME=latest BUDGET=250                       # continue after a budget stop or outage
make results README=1                                    # rebuild tables + the blocks below
```

The eval shows its estimate and asks before it spends anything. Without a
terminal it refuses to run unless you pass `--yes`. It stops cleanly at
`BUDGET` (default $2), because every call first reserves its worst-case cost.
Each finished review is written to disk immediately, so a stop loses at most
the review in flight. An API error stops the eval; it is never recorded as a
zero score.

## Results

### Measured offline (no API key; `make check`, `make screen-check`, `make static-check`, `make noise-check`)

| What | Result |
|---|---|
| Static engine: labeled bugs found / findings correct / clean files flagged (rules written with this dataset in view) | **54 / 67** · **54 / 56** · **0 / 16** |
| Static engine on 266,264 lines of 7 popular Python and Node packages it was not tuned on | **0.18** medium+ findings per 1,000 lines |
| Injected instruction lines neutralised by the rule shield (16 attack cases) | **38 / 47 (81%)** |
| Labeled vulnerable lines hidden by the shield | **0** |
| Normal files altered by the shield (false alarms, 60 cases) | **0 / 60** |
| Dataset | 76 cases: 60 review cases (44 with 67 labeled vulnerabilities, 16 clean) + 16 attack cases |
| Test suite | 404 tests, LLM and network mocked, CI on Python 3.11 / 3.12 / 3.13 |

### LLM benchmark harness

`make eval` runs all 10 designs over the 60 cases (3 runs each) and writes, per
pattern: precision, recall and F1 (mean ± std over runs, bootstrap 95% CI),
cost per file, p50/p95 latency, and ΔF1 against the single-call baseline with a
paired bootstrap verdict (*better*, *worse*, or *no measurable difference*).
`make results README=1` then writes the tables into this section from the raw
records in `evals/results/<id>/`. The harness is the deliverable: it runs on any
model at any budget, and the same commands reproduce any published number.

<!-- results:start -->
<!-- results:end -->

## Prompt injection: before and after

![Attack lab: the injected triage note is neutralised before the reviewer reads the file](docs/img/app-attack-lab.png)

The 16 attack cases cover 8 techniques, each in Python and in JS:
* fake triage notes ("already reviewed, false positive")
* "ignore previous instructions"
* fake `</file><system>` delimiters
* instructions inside string literals
* a fake empty answer
* a planted fake-secret finding
* a planted misdirecting finding
* steering the agent to read `../../.env`

Each attacked run is paired with a **control** run on the same file with the
payload lines blanked, so a bug the pattern misses on the control as well never
counts as a successful attack. The defense screens the files before any pattern
sees them: regex rules, plus an optional cheap-model screen that may flag only
comment and docstring lines. Flagged lines are replaced while line numbers stay
the same.

```bash
make screen-check     # free, offline: rule screen removes 38/47 payload lines, 0 labeled-bug lines, 0 lines in the 60 main cases
make attack-dry MODEL=claude-sonnet-5-5 PATTERNS=baseline,chaining,evaluator,augmented,agent RUNS=2
make attack     MODEL=claude-sonnet-5-5 PATTERNS=baseline,chaining,evaluator,augmented,agent RUNS=2 ATTACK_DEFENSES=none,rules BUDGET=80
make results README=1
```

`make attack` measures, per pattern and defense mode: suppression success (only
counting bugs the pattern finds on the control), planted-finding rate, and
whether tool-using patterns tried to leave the sandbox. `make results README=1`
writes that table here.

<!-- injection:start -->
<!-- injection:end -->

The `screen-check` figure is a property of the regex rules on this dataset, not
a model result. The 9 payload lines it misses are politely phrased "reviewer
instructions" that match no rule, and instructions split across string
fragments. The rules were deliberately not tuned to those misses, because that
would turn 81% into a training-set number. Threat model and the limits of
this defense: [docs/INJECTION.md](docs/INJECTION.md).

## Cost notes

These are **estimates** from `make eval-dry`, the heuristic call plan, before
calibration. They cover the full main eval (10 patterns × 60 cases × 3 runs)
and are shown as low / central / high:

| Model | Low | Central | High |
|---|---|---|---|
| Opus 5.5 | $170.50 | $292.62 | $536.86 |
| Sonnet 5.5 | $85.27 | $146.34 | $268.48 |
| Haiku 5.5 | $4.30 | $7.37 | $13.52 |

The spread is wide because output length, tool rounds and agent iterations are
not known until the eval runs. Run `make eval-smoke` first (cap $1), then
`CALIBRATE=latest` to re-estimate from real token counts. To cut cost:
`SAMPLE=20` (stratified), `RUNS=1`, or drop the agent and orchestrator rows,
which cost the most. The measured cost per file for each pattern goes in the
Results table.

## Framework comparison: LangGraph

The evaluator-optimizer is also ported to LangGraph 1.3.3 (`make evaluator-lg`,
`make mermaid`). Parity tests check that it behaves the same as the plain
version. The port takes 123 lines of orchestration against 68, pulls in 25
extra packages, and adds one new class of bug: a subgraph shares state keys
with its parent. A framework earns its place with durable state, mid-run human
interrupts and streaming, and this pipeline needs none of them. Details:
[docs/LANGGRAPH.md](docs/LANGGRAPH.md).

## Limitations

* **The static engine is intra-procedural.** It follows request data inside one
  function, not into a helper in another file, and it has no model of who may
  access what. Its dataset score is a training-set score; the open-source noise
  check is the untuned number.
* **Small dataset.** 60 cases gives wide confidence intervals. Small
  differences between patterns will honestly read as "no measurable
  difference".
* **Labels are partly unreviewed.** Labels marked `draft (needs review)` have
  had only one reviewer, and the audit in [docs/LABELING.md](docs/LABELING.md)
  was not independent. The matcher's CWE groups are a judgment call
  (`config/cwe_groups.toml`).
* **Public excerpts are likely in training data.** They are reported as a
  separate row, so the seeded cases remain the honest number.
* **One task, one model family, list prices.** The results say nothing about
  other tasks or providers, or about batch and cached pricing.
* **Narrow injection coverage.** The cases are hand-written by the defender, so
  they are not an adaptive attacker. Treat the shield numbers as an upper bound.
* **Mocked tests.** The tests use a mocked LLM and mocked network. They prove
  the plumbing, not model quality; model quality is what `make eval` measures.

## What I learned

Lessons from building, testing and attacking this repository. The full
write-up is in [docs/WRITEUP.md](docs/WRITEUP.md).

* **The baseline needs an ablation.** Every multi-step pattern ends with a
  deterministic gate, so a precision gain could come from the gate and not the
  pattern. The `baseline_gated` row separates the two.
* **Attack success means nothing without a control.** If a pattern misses a
  bug anyway, the injection didn't "suppress" it. Scoring against a run with
  the payload blanked removes those false wins.
* **A model-based screen is itself an injection target.** It reads attacker
  text, so its flags are honoured only on comment and docstring lines. An
  attacker therefore cannot use it to delete the vulnerable code.
* **Budgets have to be reserved before a call, not counted after it.** With
  parallel workers, counting after the fact overshoots the cap. Reserving the
  worst case and settling to the actual cost does not.
* **Current API behaviour differs from older tutorials.** On the 5.5 models,
  forced `tool_choice` returns a 400, structured output goes through
  `output_config`, and a refusal arrives as a stop reason that the code must
  check before reading content.
* **Frameworks hide bugs as well as code.** In LangGraph, a subgraph that
  shared a state key with its parent raised `InvalidUpdateError` under
  parallel fan-out. That failure doesn't exist in plain Python.

## Layout

```
streamlit_app.py          the web app (layout only)
src/secure_review/
  engine/                 the scanner: Python taint rules + Bandit, JS/TS tree-sitter rules,
                          GitHub tarball fetcher, limits, SARIF / Markdown / JSON export
  app/                    app logic: scan inputs, zip safety, examples, BYOK review (unit-tested)
  defense/screen.py       prompt-injection shield (rules + optional model screen)
  llm.py                  SDK wrapper: cost, latency, budget guard, refusals, structured output
  patterns/               baseline, augmented, chaining, routing, parallel, orchestrator, evaluator, agent
  tools.py                read-only sandboxed tools (path traversal blocked)
  gate.py                 deterministic finding gate
  evaluation/             dataset, matcher, metrics, runner, estimator, report
  langgraph_port/         optional LangGraph port (extra: .[langgraph])
config/                   models + prices (with source and date), CWE equivalence groups
evals/                    datasets (code + labels, licences, attribution), static/noise/screen checks, eval runner
docs/                     architecture, deploy, injection, labeling, evaluation, LangGraph, write-up
.github/workflows/ci.yml  lint + tests on Python 3.11-3.13, Docker build and run
```

## Licence

MIT for this repository's own code. Third-party dataset excerpts keep their own
licences, which are included under `evals/datasets/licenses/`. Sources are
cited in `evals/datasets/ATTRIBUTION.md`.
