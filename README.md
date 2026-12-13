# canary

Which agent patterns earn their complexity, and which survive prompt injection? Built from scratch, benchmarked, and attacked.

Every pattern from Anthropic's "Building effective agents", built from scratch on
the Anthropic SDK, measured against a single well-prompted call on a labeled
vulnerability dataset, then attacked with prompt injections hidden in the code it
reviews.

> **Status: Part 1 of 10.** Core contract (`schema.py`), model wrapper with cost,
> latency and a hard budget cap (`llm.py`), per-run traces, config and tests.
> No results yet. Every number in this README will come from scripts in this repo.

## Quickstart (Part 1)

```bash
make install          # venv + pinned deps
make check            # ruff + pytest (no API key needed; the LLM is mocked)
ant auth login        # or: export ANTHROPIC_API_KEY=...
make smoke            # one real call on Haiku 5.5, well under $0.01, capped at $0.05
```

## Layout

```
config/models.toml        model ids, request defaults, budget, price table (with source + date)
src/secure_review/
  schema.py               Finding / ReviewOutput / Report + API JSON schema
  llm.py                  SDK wrapper: cost, latency, budget guard, refusals, structured output
  trace.py                JSONL trace per run, secret redaction
  config.py               settings loader (file < env < CLI)
  patterns/ defense/ langgraph_port/   (Parts 2 to 9)
evals/                    datasets, harness, results (Parts 2, 7, 8)
docs/architecture.md      design and the decisions behind it
docs/SCOPE.md             scope critique, licences, cost estimate
```

## Results

_Placeholder. Filled by `make eval` (Part 7)._

## Licence

MIT for this repository's own code. Third-party dataset files keep their own
licences; see `evals/datasets/ATTRIBUTION.md` (Part 2).
