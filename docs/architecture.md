# Architecture

Status: Part 1 of 10. Sections marked *(planned)* are filled in by later parts.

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
