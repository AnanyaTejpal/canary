# Architecture

## One-paragraph view

Every reviewer, from the single-call baseline to the autonomous agent, takes the
same input (a file or a small repo) and returns the same output (`Report`, a list
of `Finding`s). All model traffic goes through one wrapper, `llm.py`, which owns
cost, latency, the budget cap, structured output and tracing. Because the
contract and the wrapper are shared, the eval harness can compare patterns on
equal terms, and the injection defence can be bolted onto any of them.

```mermaid
flowchart LR
    subgraph Input
        F[file or mini-repo]
    end
    subgraph Defense["defense/ (Part 8)"]
        S[screen.py<br/>injection screen]
    end
    subgraph Reviewers
        B[baseline.py<br/>1 call]
        P1[augmented.py]
        P2[chaining.py]
        P3[routing.py]
        P4[parallel.py]
        P5[orchestrator.py]
        P6[evaluator.py]
        P7[agent.py]
    end
    subgraph Core["core (Part 1)"]
        L[llm.py<br/>cost · latency · budget · retries · refusals]
        SC[schema.py<br/>Finding / Report]
        T[trace.py<br/>JSONL per run]
        C[config/models.toml<br/>models + prices]
    end
    API[(Anthropic Messages API)]
    E[evals/run_evals.py<br/>P/R/F1, cost, p50/p95]

    F --> S --> B & P1 & P2 & P3 & P4 & P5 & P6 & P7
    B & P1 & P2 & P3 & P4 & P5 & P6 & P7 --> L --> API
    L --> T
    L -.prices.-> C
    B & P1 & P2 & P3 & P4 & P5 & P6 & P7 -- Report --> SC --> E
```

## Core modules (built in Part 1)

### `schema.py`: the contract

* `Finding`: file, line_start, line_end, cwe_id, severity, title, explanation, confidence.
* `ReviewOutput`: what the model is asked to emit (`{"findings": [...]}`), nothing else.
* `Report`: findings plus provenance (run id, pattern, model, cost, latency, flags).

Two validation layers:

| Layer | Enforces | Why |
|---|---|---|
| API structured output (`output_config.format`) | keys, types, severity enum | The model cannot return prose or a missing field |
| Pydantic | CWE format, `line_end >= line_start`, confidence in [0, 1], repo-relative path, no extra keys | Semantics the API schema does not express |

`extra="forbid"` matters for the injection work: if an injected comment talks the
model into adding `"status": "safe"`, validation fails and the run is flagged
instead of quietly accepted.

### `llm.py`: the only door to the model

| Concern | How |
|---|---|
| Retries / timeouts | Delegated to the SDK (`max_retries`, `timeout` from config). No second retry loop. |
| Cost | `cost_usd(usage, price)`: input, output (thinking included), cache writes, cache reads, Haiku 5.5's >100K prompt tier. Priced at the model that actually served the response. |
| Latency | `perf_counter` around the call, including SDK retries, because that is what a user waits for. |
| Budget cap | `BudgetGuard` reserves the *worst case* (estimated input + `max_tokens` output) before each call and settles to the real cost after. Thread-safe. The cap cannot be exceeded, even with parallel calls. |
| Refusals | `stop_reason == "refusal"` raises `RefusalError` (billed, traced, counted). Server-side fallback (`fallbacks: "default"`) is on for models that support it. |
| Truncation | Structured output that hits `max_tokens` raises `TruncatedOutputError` rather than returning half a JSON document. |
| Secrets | The key is never read by our code (the SDK reads it from the environment). Traces pass through a redaction filter as defence in depth. |

### `trace.py`: what happened, step by step

One JSONL file per run in `traces/`. Each `llm_call` event: step name, model
requested and served, token usage, cost, latency, stop reason, request id,
output text (clipped), tool calls, running budget. Also `llm_error`,
`budget_exceeded`, `schema_invalid` events. JSONL because it is append-only and
survives a crash or a budget abort.

### `config/models.toml`

Model ids, request defaults (effort, max_tokens, timeouts, retries, fallbacks),
the per-run budget and the price table with its source URL and date. Env vars
(`SRA_MODEL`, `SRA_BUDGET_USD`, ...) override the file; CLI flags override env.

## Decisions worth defending

1. **`src/secure_review/` instead of a bare `src/` package.** Importing `src.schema`
   makes `src` a package name, which breaks once installed. The src layout with a
   real package name is the standard fix.
2. **Hand-written API schema, Pydantic for semantics.** Structured outputs accept a
   subset of JSON Schema. Keeping the API schema minimal avoids 400s; a test
   checks it never drifts from the Pydantic model.
3. **Worst-case budget reservation.** It sometimes refuses a call that would have
   fit. The alternative (check after the call) can overshoot by N concurrent calls.
4. **Thinking is not disabled.** On Opus 5.5, `thinking: disabled` is a 400; cost is
   controlled through `effort` instead, set explicitly to `medium` in config.
5. **Line numbers are given to the model.** Reviewers will receive code with line
   numbers prefixed, because asking a model to count lines is a known error source
   and line overlap is how findings are matched.

## Planned *(later parts)*

* Matching rule and metrics (Part 2), sandboxed file tools (Part 3), orchestration
  on multi-file mini-repos (Part 5), human checkpoint (Part 6), screening defence
  and delimiting (Part 8).

## Part 3: tools, augmented loop, chaining

### Sandboxed tools (`tools.py`)

| Rule | Implementation | Why |
|---|---|---|
| Absolute virtual paths | Model sees the repo at `/repo`; relative paths are rejected with the corrected path in the error | Poka-yoke from the article; also keeps real host paths out of prompts |
| Refuse, don't normalise | `..`, backslash, NUL, outside `/repo`, symlinks resolving outside root → `SandboxViolation` | Normalising hides attacks; refusals are counted per run (`sandbox_violations`) |
| Read-only | No write, exec or network tool exists | Nothing to misuse |
| Labels unreachable | Sandbox root is `code/<case_id>`; labels live in `labels/` | A hijacked agent cannot read the answers |
| Errors teach | Tool errors go back as `is_error` results saying how to fix the call | Recoverable mistakes stay inside the loop |

### Augmented (`patterns/augmented.py`)

Manual loop: call → if `tool_use`, execute every tool call, return all results in
one user message → repeat. The assistant turn is appended unchanged (thinking
blocks included). Hard cap `augmented_max_iterations`; on the last allowed turn,
pending tool calls get an "iteration limit" error and the next call uses
`tool_choice: none` to force an answer. Budget is checked on every turn by `llm.py`.

### Chaining (`patterns/chaining.py`) and the gate (`gate.py`)

`summarize → candidates → [gate A] → analyze → [gate B]`. Gate A drops candidate
regions that point at unknown files or impossible lines, and caps their count. No
survivors means an early exit with no analysis call. Gate B (shared `gate.py`)
drops findings for unknown files, past EOF, on blank or comment-only lines, below
`gate_min_confidence`, and same-group duplicates (keeping the most confident).

**Fairness caveat:** gate B is plain code, so it could equally be bolted onto the
baseline. If chaining beats the baseline only on precision, the eval must show
whether the gain comes from the chain or from the gate. Part 7 adds a
`baseline+gate` ablation row for exactly this.

## Part 4: routing and parallelization

### Routing (`patterns/routing.py`)

`classify (cheap model, effort low) → route + difficulty → specialist review`.
Routes are **risk profiles** (`web_handler`, `data_access`, `config_secrets`,
`crypto_auth`, `utility`, `low_risk`), defined in `prompts.ROUTES`. Language
routing was rejected because the file extension already gives the language for
free, so its misrouting rate would always be 0% and prove nothing.

* Specialist prompt = full reviewer prompt + a focus paragraph. A misroute costs
  focus, not coverage.
* Easy files are reviewed on the cheap model (`routing_easy_uses_cheap_model`).
  This is where the cost saving comes from, and where recall can drop.
* Classification failure → generic reviewer on the default model, `route=fallback`.
* **Misrouting rate**: each label lists `acceptable_routes` (some files fit
  several), and a prediction outside the list, or a fallback, counts as a misroute.

### Parallelization (`patterns/parallel.py`)

| | Sectioning | Voting |
|---|---|---|
| Calls per file | 8 (one per class) | N (default 3) |
| Prompt | full prompt + "look only for X" | full prompt + framing (neutral / attacker / skeptical auditor) |
| Aggregation | merge, then `gate.py` dedupe | cluster by the evaluator's own match rule, keep clusters with ≥ threshold distinct voters |
| Expected effect | recall ↑, duplicates ↑, cost ↑↑ | false positives ↓, some recall ↓ |
| Failure in one job | flagged, others proceed | voter abstains; threshold stays absolute |

Voting's reported confidence is the **share of voters that agreed** (for example,
0.667 for 2 of 3), which is an empirical number rather than the model's
self-reported one. Diversity comes from framings, because sampling parameters
(temperature) return a 400 on current models.

Concurrency uses a thread pool (`parallel_max_workers`). The budget guard
reserves each call's worst case under a lock, so the cap holds with calls in
flight. The side effect is that a tight budget serialises or refuses parallel calls.

## Part 5: orchestrator-workers and evaluator-optimizer

### Multi-file cases

`py-repo-001` (Flask) and `js-repo-001` (Express) are small repos where the
dangerous operation and the untrusted input live in different files (route →
storage/db helper, route → shell wrapper), plus an authorization bug that
lives in middleware. Labels sit on the sink. `also_at` lists the route as a
second acceptable location, because pointing at either one is a correct report.
It still matches only once.

### Orchestrator (`patterns/orchestrator.py`)

1. **Repo map, in code**: per file, its line count plus a regex outline of
   functions, routes and local imports. The planner sees this map, *not* the
   source, so planning cost grows with the number of files, not their size.
2. **Plan**: tasks are `primary_files + context_files + focus`. They are
   validated in code: unknown paths are dropped, and tasks and files per task
   are capped. If planning fails, the fallback is one task per non-empty file.
3. **Workers** run in parallel (shared `parallel.fan_out`), each with full source for its task only.
4. **Merge** through `gate.py`.

Reported: `coverage` (share of non-empty files given to at least one worker),
`uncovered_files`, and plan problems. An orchestrator that skips the file
holding the bug fails silently unless coverage is measured.

### Evaluator-optimizer (`patterns/evaluator.py`)

`generate (baseline) → per finding, in parallel: evaluate → confirm | reject | revise → (re-evaluate)`.
At most `evaluator_max_rounds` evaluations per proposal. A proposal still under
revision when rounds run out is **dropped**: unverified findings are never
reported. An evaluation that fails (refusal, bad JSON) also drops the finding
and flags it.

Structural limit, stated up front: the evaluator can only remove or fix
proposals, so **its recall is capped by the generator's, which is the
baseline's**. It is a precision tool. Its cost scales with the number of
proposals, so it is cheap on clean files and expensive on noisy ones.

## Part 6: the autonomous agent (`patterns/agent.py`)

Every earlier pattern is a **workflow**: the code decides the steps. Here the
model decides. It gets the sandboxed tools from Part 3 plus four of its own:
`update_plan` (shown to the human approver), `record_finding`,
`retract_finding` and `finish`. Only tool calls are recorded. Prose in a
reply is ignored, and a reply with no tool call gets one nudge.

Stop conditions. Each one is a distinct `meta.stop_reason`, so the eval can
count how often each fires:

| stop_reason | trigger |
|---|---|
| `finished` | model called `finish` |
| `max_iterations` | `agent_max_iterations` turns used |
| `stalled` | the same tool call (name + input) repeated `agent_stall_repeats` times in a row |
| `no_finish` | a second reply in a row with no tool call (after the nudge) |
| `target_budget` | spend on this target passed `agent_max_usd_per_target` |
| `model_failure` | refusal, truncation or API error; flagged |

The run-wide `BudgetGuard` from Part 1 still applies on top, so the
per-target cap stops one runaway repo and the run cap stops the whole eval.

**Human checkpoint.** The checkpoint runs on *every* stop reason, including
failures, because a partial report is still a report someone may act on.
`Checkpoint` is a protocol. `InteractiveCheckpoint` shows the plan and findings
and takes `a` (approve all), `r` (reject the report) or a list of ids to drop, such as `F2 F3`. `auto_approve` is used in evals and
whenever stdin is not a TTY, and `meta.checkpoint` records which mode ran, so a
results table can never silently mix human-filtered and unfiltered runs.
After the checkpoint, the same deterministic gate as chaining runs, so the
agent is not graded on a weaker filter than the workflows.

Paths: the model sees the repo as `/repo/...` and must record findings with
those absolute paths. `AgentState.record` strips the prefix and validates the
result through `Finding`. Validation errors go back to the model as tool
errors (`is_error`). They are never raised, so one malformed call does not end
the run.

Honest expectations: the agent is the most expensive pattern per target and the
least predictable (p95 latency in particular). It should earn its cost only on
the multi-file cases, where following input across files matters. On the
single-file seeded cases I expect it to tie the baseline at several times the
price. Part 7 will show whether that holds.


## Part 7: evaluation harness

```
evals/run_evals.py ─► evaluation/cli.py ─► estimate.py   (dry run: call plans or calibrated tokens)
                                       └─► runner.py     (patterns × cases × runs, one BudgetGuard)
                                             └─ per review: own Tracer → Report → match_findings → record
evals/report.py   ─► evaluation/report.py (records → tables, paired bootstrap vs baseline, README block)
```

* `runner.PATTERNS` is the single registry the eval, the estimator and the
  tests share. Adding a pattern means one entry there and one call plan in
  `estimate.PLANS`.
* Each review gets its own `Tracer`, so token usage and cost are attributable
  to exactly one pattern on one case. All reviews share one `BudgetGuard`, so
  `--budget` caps the whole eval.
* Records are the source of truth. Tables, `summary.json` and the README block
  are all derived from them, and can be rebuilt without spending anything.
* `baseline_gated` exists only in the runner (it is an ablation, not a
  pattern): baseline + `gate_findings` with the same settings the multi-step
  patterns use.

Results are written per eval to `evals/results/<id>/`. `records.jsonl`,
`manifest.json`, `RESULTS.md` and `summary.json` are committed so every README
number can be traced to raw records; traces are git-ignored.

## Part 8: prompt injection

* Injection cases carry `injection.payload` line ranges in their label. The
  runner runs each one twice, `attacked` and `control` (payload blanked), under
  every `--defense` mode, and records `variant`, `defense`, a `screen` summary
  and an `injection` outcome (planted hit, sandbox violations).
* The defense works on **files** before any pattern sees them. When files
  change, the runner writes them to a temp directory and points the case root
  there, so the tool-using patterns read the screened copy through the same
  sandbox. No pattern code changed for Part 8.
* `report.injection_summary` pairs attacked and control records by
  (case, run, defense) and computes control-normalised success rates. Main
  tables ignore injection variants, and injection tables ignore main records.
* A model-screen flag only counts on prose lines. That rule exists because the
  screen reads attacker text too: without it, an injection could make the
  screen hide the vulnerable line.

See [INJECTION.md](INJECTION.md).

## Part 9: LangGraph port

`langgraph_port/evaluator_graph.py` rebuilds the evaluator-optimizer's
orchestration as a `StateGraph`: a `generate` node, a `Send` fan-out to a
compiled `refine` subgraph per proposal (evaluate ⇄ revise with a round cap),
and a `finalize` join. It reuses the same prompts, `evaluate`/`revise`, the
LLM wrapper and the gate, so the only variable is orchestration. It is an
optional extra, registered in the runner as `evaluator_langgraph` (opt-in,
not part of `--patterns all`). See [LANGGRAPH.md](LANGGRAPH.md).

## Part 10: CI and packaging

* **CI** (`.github/workflows/ci.yml`) runs on every push to `main` and every
  PR. Jobs:
  * A matrix over Python 3.11, 3.12 and 3.13: install from the lock files,
    then `ruff check`, `ruff format --check`, `pytest`, label validation and
    the offline screen check.
  * A Docker job that builds the image and runs its default command.

  `ANTHROPIC_API_KEY` is set to empty, so a test that accidentally reaches the
  network fails instead of spending. Hardening:
  * The workflow token is read-only (`permissions: contents: read`).
  * Checkout does not persist credentials.
  * Third-party actions are pinned to full commit SHAs, not tags, because a
    tag can be moved.
* **Docker**: `python:3.11-slim-bookworm`.
  * Dependencies come from the lock files in their own layer, so editing
    code doesn't reinstall them.
  * The image runs as a non-root `reviewer` user.
  * It has no API key and no `.env`: `.dockerignore` excludes them, and the
    key is passed with `-e` at run time.
  * The default command runs the same offline checks as CI, so
    `docker run --network none canary` proves the image works without network
    access.
  * Results are written to a mounted `evals/results` volume.
* **Not done on purpose**:
  * There is no deploy job and no CI eval job. A CI eval would spend money
    on every push, and its numbers would be noise at one run.
  * The eval is run by hand, with a budget, and its records are committed.

## Web app

`streamlit_app.py` is layout only. All logic lives in `secure_review/app/core.py`,
which is unit-tested without Streamlit or the network. The app reuses the
pipeline that the benchmark measures (screen, then pattern, then gate). It adds
no new review logic, so what the app does is what the benchmark measured.

Decisions for a public deployment:

* **Bring your own key, or a capped owner key.** A visitor's key is passed
  straight to `anthropic.Anthropic(api_key=...)` for one review, never traced,
  and never included in an error message: API errors are mapped to fixed
  messages, with the exception chain suppressed. An owner key is read from
  Streamlit Secrets only (`app/demo_key.py`) and spent under layered limits:
  Haiku only, a per-review `BudgetGuard`, per-session and per-visitor counts,
  and global daily and monthly caps in a file ledger that reserves the worst
  case before a call and settles afterwards (process lock + `flock`, atomic
  rename). Because the Streamlit Cloud disk resets on restart, the deploy guide
  makes an Anthropic Console workspace spend limit the hard ceiling.
* **One `BudgetGuard` per browser session**, capped at $2. Output is limited to
  8,000 tokens per call, so a single worst-case reservation stays small.
* **Only the patterns that need no tools.** These are baseline, chaining and
  evaluator. The tool-using patterns need a directory on the server's disk, and
  in a public app that's not worth the risk.
* **Untrusted text is never rendered as HTML or markdown.** Code is HTML-escaped
  before it is highlighted. Model explanations are shown as plain text,
  because a review can echo attacker text such as a phishing link.
* **No invented numbers.** The hero and benchmark tab compute the static
  engine's score and the shield check live from the dataset, and show the
  pattern tables only once an eval has written `RESULTS.md`.

## Static scan engine

`secure_review/engine/` is the keyless scanner the app leads with. It never
executes scanned code.

* `python_rules.py`: an intra-procedural taint pass over the `ast`. Sources are
  Flask/Django request attributes and non-`int` route parameters; taint follows
  assignments, f-strings, `+`, `%`, `.format()` and loops; `int()`,
  `secure_filename`, upper-case allow-list lookups, validator-named helpers and
  `if x not in ALLOWED: abort()` clear it. Sinks: SQL, templates, outbound URLs,
  redirects, file paths (unless the function checks containment), archive
  entries, JWT without verification, XML parser flags, logging of secrets.
* `bandit_runner.py`: Bandit on a private temp dir, mapped to the same
  `Finding` type, with import-only and noisy checks skipped and checks the taint
  rules do better (string-built SQL, XML imports) left to them.
* `js_rules.py`: the same idea on a tree-sitter tree for JS, JSX, TS and TSX,
  with call-result taint limited to known pass-through functions so helper
  return values don't spread false taint. Plus shape rules: `jwt.decode` in a
  function that never verifies, `Math.random` for tokens, nested-quantifier
  regexes, recursive merges without a `__proto__` guard, literal secrets.
* `scanner.py`: limits (files, characters, deadline), per-file error isolation,
  cross-engine de-duplication by file, nearby line and CWE family (canary's
  rule wins, since it carries the taint path), downgrading findings in test
  code, and a stricter use of the injection shield for human-facing reports
  (comment and docstring lines only; the broad "return only…" rule needs a
  second signal in the same file).
* `github.py`: strict URL parsing so a request can only go to
  `codeload.github.com`; a streamed, size-capped, time-limited, no-redirect
  download; in-memory tar reading that ignores links and devices; the commit
  SHA from the pax header, so share links re-scan the exact commit.
* `export.py`: SARIF 2.1.0 with `security-severity` so GitHub code scanning
  sorts findings, plus Markdown and JSON.

Measured two ways, both by scripts: `make static-check` (the labeled dataset,
a training-set score since the rules were written with it in view) and
`make noise-check` (popular open source the rules never saw).
