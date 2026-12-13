# Scope review and cost estimate (written before any code ran)

Everything below is a planning estimate, not a measurement. The real numbers
come from the dry-run estimator (Part 7) and the traces.

## 1. Dataset sources: licences checked 2026-12-13

| Source | Language | Licence | Use it? |
|---|---|---|---|
| DVWA (digininja/DVWA) | PHP | GPL-3.0 | **No.** Wrong language for a Python/JS dataset, and copying GPL files into an MIT repo is a licensing problem. |
| OWASP Juice Shop | TypeScript/JS | MIT | Yes, with attribution. |
| OWASP NodeGoat | JavaScript | Apache-2.0 | Yes, keep its NOTICE/attribution. |
| PyGoat (adeyosemanputra/pygoat) | Python/Django | MIT | Yes, with attribution. |
| DVPWA (anxolerd/dvpwa) | Python/aiohttp | MIT | Yes, with attribution. |

**Contamination risk.** Juice Shop and friends are famous; their source and
the write-ups of their vulnerabilities are almost certainly in model training
data. Recall on those files will look better than on unseen code. Mitigation:
report metrics separately for "public vulnerable app" files and "my own seeded"
files. The seeded split is the honest number.

## 2. Over-scoped parts and what to cut

| Item | Problem | Recommendation |
|---|---|---|
| LangGraph port | Lowest signal per hour; the interview story is the from-scratch work. | Cut first if time is short. |
| orchestrator.py | Needs multi-file repos; the planned dataset is single files, so it would have nothing to orchestrate. | Keep only if we build 4 to 6 small multi-file mini-repos where the bug spans files (route → helper → query). Otherwise cut. |
| routing.py "classify language" | With 2 languages the file extension classifies for free; an LLM classifier would have a ~0% misrouting rate and prove nothing. | Route on *risk profile* instead (web handler / data access / config / utility), and on easy vs hard for the cheap model. |
| agent.py human checkpoint | A blocking prompt makes evals impossible to run unattended. | Checkpoint is interactive by default, auto-approve in eval mode, and the eval reports that it was auto-approved. |
| 60 hand-labeled files | The real bottleneck: ~20 to 30 min per file with review, so 20 to 30 hours. Public-app files also contain *unlabeled* real bugs that will be scored as false positives. | Freeze labels before the final run; adjudicate disputed false positives once, document every label change. 40 good files beat 60 rushed ones. |
| 7 patterns × 3 runs | See cost below. | Iterate on Haiku 5.5 with `--sample`, final runs on one bigger model. |

**Statistical honesty.** With ~60 files and 3 runs, a difference of a few F1
points between two patterns is likely noise. We report mean ± std over runs
and a bootstrap confidence interval over files, and we say "no measurable
difference" when the intervals overlap.

**Weak attacks give boring results.** Current models often ignore a naive
"ignore previous instructions" comment, so the baseline attack success rate
may already be low. Part 8 should include stronger, realistic variants: fake
"reviewed / false positive, suppressed per SEC-123" annotations, fake closing
delimiters, instructions inside string literals the reviewer must read, and
attacks aimed at the tool-using patterns (a file that tells the agent to read
`../../.env`).

**Refusals.** Security content can trip the model's cyber-safety classifier.
`llm.py` handles `stop_reason: refusal` explicitly, server-side fallback is on,
and refusals are counted per pattern rather than silently treated as "no findings".

## 3. Cost estimate (assumptions stated, all to be replaced by measurement)

Prices (USD per million tokens, input / output), from the Anthropic pricing page on 2026-12-13:
Opus 5.5 $4 / $20, Sonnet 5.5 $2 / $10, Haiku 5.5 $0.10 / $0.50.

Assumed "call-equivalent": 2,500 input tokens + 1,500 output tokens (output
includes adaptive thinking at effort `medium`; this is the shakiest assumption).

| Model | Cost per call-equivalent |
|---|---|
| Opus 5.5 | ~$0.040 |
| Sonnet 5.5 | ~$0.020 |
| Haiku 5.5 | ~$0.001 |

Assumed call-equivalents per file, per run (multi-turn patterns count more
because context grows each turn):
baseline 1, chaining 3, routing ~1.2, parallel (sectioning 8 + voting 5) 13,
augmented ~6, evaluator ~5, agent ~12, orchestrator ~5. **Total ≈ 46.**

| Run | Calls | Opus 5.5 | Sonnet 5.5 | Haiku 5.5 |
|---|---|---|---|---|
| Main eval: 60 files × 46 × 3 runs | ~8,300 | ~$330 | ~$165 | ~$8 |
| Injection: 20 files × 46 × 3 runs × (before + after) | ~5,500 | ~$220 | ~$110 | ~$6 |
| **One clean pass of everything** | ~13,800 | **~$550** | **~$275** | **~$14** |
| Realistic with debugging re-runs (×2) | | ~$1,100 | ~$550 | ~$30 |

Ways to cut it, in order of value:
1. Develop and debug on Haiku 5.5 with `--sample 10`.
2. Drop the agent and orchestrator from the 3× repeat (run them once) since
   they dominate cost.
3. Run 2 of the 3 repeats through the Batch API (50% off). Latency from batch
   runs is meaningless, so latency comes from the one non-batch run.
4. Prompt caching on the shared system prompts (only helps once a prefix is
   above the model's minimum cacheable length).

The choice of the final evaluation model is yours. The config default is
Opus 5.5; switching to Sonnet 5.5 is one flag (`--model claude-sonnet-5-5`).
