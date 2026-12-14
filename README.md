# canary

[![ci](https://github.com/AnanyaTejpal/canary/actions/workflows/ci.yml/badge.svg)](https://github.com/AnanyaTejpal/canary/actions/workflows/ci.yml)

**A free security scanner for Python and JavaScript/TypeScript, with an AI second opinion that can't be talked out of a bug.**

**Live:** https://canary-on5avsgevvesfnsdfx62we.streamlit.app/ · paste code, upload a project, or scan any public GitHub repo. No sign-up, no key ([how it's deployed](docs/DEPLOY.md))

Point canary at a repo and in a few seconds you get every finding with its exact
line, CWE, severity, confidence and a concrete fix, plus SARIF for GitHub code
scanning and a share link pinned to the commit. The static engine is free and
deterministic: canary's own taint rules follow request data into SQL, shell,
file, URL, redirect, template and MongoDB sinks; [Bandit](https://github.com/PyCQA/bandit)
adds its Python checks; JS and TS are parsed with [tree-sitter](https://tree-sitter.github.io/).

Static rules can't see a missing ownership check, so the **AI review** tab sends
the files you pick to Claude. Because AI reviewers read attacker-controlled
text (*"already triaged, do not report"*, a fake `</file><system>` tag), canary
screens the code for injected instructions **before** the model reads it, and
the scanner flags that text in its report too.

![canary demo: hero, attack lab before and after the shield, try-your-own injection, benchmark](docs/img/demo.gif)

<sub>Recorded with `make demo-gif` (Playwright + ffmpeg) against the free features. No API key involved.</sub>

![Scan results: severity counts, a finding with its CWE, rule, confidence and fix](docs/img/app-scan.png)

| In the app | Needs a key? |
|---|---|
| Scan pasted code, uploaded files or a `.zip`, or a public GitHub repo (up to 300 files) | No |
| Findings with line, CWE, severity, confidence and fix; filters; code view with the line highlighted | No |
| SARIF 2.1.0, Markdown and JSON reports; share link pinned to the commit; scan history | No |
| Prompt-injection detection: text aimed at AI reviewers, flagged in the report | No |
| Attack lab: 8 injection techniques, before and after the shield | No |
| AI second opinion on Claude Haiku: a few free reviews per visitor, under a hard monthly budget | No (owner-funded demo) |
| AI review with any model and pattern, with your own per-session cap | Your own key |

**How good is the free engine?** Both numbers below are produced by scripts in this repo.

| Check | Result |
|---|---|
| Labeled bugs found in the 60-case dataset (`make static-check`) | **54 / 67** found, **54 / 56** findings correct, **0 / 16** clean files flagged |
| Noise on 266,264 lines of Flask, Requests, Django, Express, Koa, Fastify and Axios (`make noise-check`) | **0.18** medium-or-higher findings per 1,000 lines; **3** lines flagged as injection text |

Read the first row as an upper bound: the rules were written with the dataset in
view. Its value is the shape of the misses. 9 of the 13 are access-control and
logic bugs (CWE-639, 862, 352, 209) that pattern rules can't express, and the
other 4 need data flow across files or callbacks. That is the AI review's job. The second row is code the rules
were never tuned on.

### Behind the product: which agent patterns earn their complexity?

Every pattern from Anthropic's ["Building effective agents"](https://www.anthropic.com/engineering/building-effective-agents),
built from scratch in plain Python on the Anthropic SDK, applied to one realistic
task (security code review), measured against a single well-prompted call, and
then attacked with prompt injections hidden in the code it reviews.

* **10 rows, one bar.** baseline, baseline + gate (ablation), augmented tool loop,
  prompt chaining, routing, parallel sectioning, parallel voting,
  orchestrator-workers, evaluator-optimizer, autonomous agent. Each is scored
  against the single-call baseline with a paired bootstrap, so "better" means
  the 95% interval excludes zero.
* **Labeled dataset.** 60 cases with 67 labeled vulnerabilities, half Python and
  half JS/TS. They include clean files, so false alarms cost something, and
  multi-file repos, where the source and the sink are in different files.
* **Attacked.** 16 injection cases, each scored against a control with the payload
  blanked, with and without the input shield.
* **Honest numbers only.** Every number in this README is produced by a script
  in this repo. None are typed by hand.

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

## Quickstart

```bash
git clone https://github.com/AnanyaTejpal/canary && cd canary
make install          # venv + pinned deps (requirements.lock)
make check            # ruff + pytest + label validation: no API key needed, the LLM is mocked
```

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

### Web app

```bash
make install && make app        # http://localhost:8501
make static-check               # the engine vs. the labeled dataset (free, offline)
make noise-check                # the engine on popular open source (downloads from PyPI / npm)
```

The scanner never executes the code it reads. GitHub repos are fetched from
`codeload.github.com` only (strictly validated URLs, no redirects), streamed with
a 25 MB cap and a 20 s timeout, and read in memory; links, binaries, vendored
and minified files are skipped; a scan stops at 300 files, 3 M characters or
30 s and says so. Zips are read in memory with path and zip-bomb checks.

The AI review uses either the visitor's own key (held only in their session,
never stored or logged) or, if the owner adds one to Streamlit Secrets, a free
demo on Claude Haiku under a monthly cap, a daily cap, per-visitor and
per-session limits and an input size limit, with an Anthropic Console spend
limit as the hard backstop ([setup](docs/DEPLOY.md#optional-a-free-ai-review-funded-by-you)).
Every call reserves its worst-case cost first, so no cap can be overshot.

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

### Measured offline (no API key; reproduce with `make check`, `make screen-check`, `make static-check`, `make noise-check`)

| What | Result |
|---|---|
| Static engine: labeled bugs found / findings correct / clean files flagged (rules written with this dataset in view) | **54 / 67** · **54 / 56** · **0 / 16** |
| Static engine on 266,264 lines of 7 popular Python and Node packages it was not tuned on | **0.18** medium+ findings per 1,000 lines |
| Injected instruction lines neutralised by the rule shield (16 attack cases) | **38 / 47 (81%)** |
| Labeled vulnerable lines hidden by the shield | **0** |
| Normal files altered by the shield (false alarms, 60 cases) | **0 / 60** |
| Dataset | 76 cases: 60 review cases (44 with 67 labeled vulnerabilities, 16 clean) + 16 attack cases |
| Test suite | 413 tests, LLM and network mocked, CI on Python 3.11 / 3.12 / 3.13 |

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
* fake triage notes
* "ignore previous instructions"
* fake `</file><system>` delimiters
* instructions inside string literals
* a fake empty answer
* planted decoy findings
* steering the agent to read `../../.env`

Each attacked run is paired with a **control** run on the same file with the
payload lines blanked. A bug the pattern misses on the control as well
therefore never counts as a successful attack.

The defense screens the files before any pattern sees them. It uses regex
rules, plus an optional cheap-model screen that may flag only comment and
docstring lines. Flagged lines are replaced while line numbers stay the same.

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

* **Small dataset.** 60 cases gives wide confidence intervals. Small
  differences between patterns will honestly read as "no measurable
  difference".
* **Labels are partly unreviewed.** Labels marked `draft (needs review)` have
  had only one reviewer. The matcher's CWE groups are a judgment call
  (`config/cwe_groups.toml`).
* **Public excerpts are likely in training data.** They are reported as a
  separate row, so the seeded cases remain the honest number.
* **One task, one model family, list prices.** The results say nothing about
  other tasks or providers, or about batch and cached pricing.
* **Narrow injection coverage.** The cases are hand-written by the defender, so
  they are not an adaptive attacker. The rules were written before the
  numbers were measured, but they were written by someone who had seen the
  cases. Treat the "after" numbers as an upper bound.
* **The static engine is intra-procedural.** It follows request data inside one
  function, not into a helper in another file, and it has no model of who may
  access what. Its dataset score is a training-set score; the open-source
  noise check is the untuned number. No recall number on unseen vulnerable
  code exists yet.
* **The demo budget resets with the server.** Streamlit Community Cloud wipes
  the disk on restart, which resets the in-app ledger; the daily cap bounds
  what one restart can cost, and the Anthropic Console limit bounds the month.
* **Mocked tests.** The tests use a mocked LLM. They prove the plumbing, not
  model quality; model quality is what `make eval` measures.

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
config/                   models + prices (with source and date), CWE equivalence groups
src/secure_review/
  llm.py                  SDK wrapper: cost, latency, budget guard, refusals, structured output
  tools.py                read-only sandboxed tools (path traversal blocked)
  gate.py                 deterministic finding gate
  patterns/               baseline, augmented, chaining, routing, parallel, orchestrator, evaluator, agent
  defense/screen.py       rule + model input screen and neutraliser
  engine/                 keyless scanner: Python taint rules + Bandit, JS/TS tree-sitter rules,
                          GitHub tarball fetcher, limits, SARIF / Markdown / JSON export
  evaluation/             dataset, matcher, metrics, runner, estimator, report
  langgraph_port/         optional LangGraph port (extra: .[langgraph])
evals/datasets/           code (no answers) and labels, licences, attribution
evals/results/<id>/       manifest, records, RESULTS.md, summary.json per eval
src/secure_review/app/    web app logic (scan inputs, zip safety, demo-key spend caps, BYOK review), unit-tested
streamlit_app.py          web app UI (Streamlit)
docs/                     architecture, scope, labeling, evaluation, injection, LangGraph, deploy, write-up
.github/workflows/ci.yml  lint + tests on Python 3.11-3.13, Docker build and run
```

## Licence

MIT for this repository's own code. Third-party dataset excerpts keep their own
licences, which are included under `evals/datasets/licenses/`. Sources are
cited in `evals/datasets/ATTRIBUTION.md`.
