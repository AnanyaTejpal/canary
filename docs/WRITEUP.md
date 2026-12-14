# canary: which agent patterns earn their complexity?

*Draft write-up. Every `[FILL: ...]` comes from `make results` / `make attack`
output. Nothing in brackets should be filled from memory or estimated.*

## The question

Anthropic's "Building effective agents" lists a ladder of patterns: a single
augmented call, prompt chaining, routing, parallelisation, orchestrator-workers,
evaluator-optimizer, and autonomous agents. It also gives one piece of advice:
use the simplest one that works. I wanted to know what "works" means in numbers
for one realistic task, security code review, and what each step up the ladder
costs.

So I built all of them from scratch in plain Python on the Anthropic SDK, with
no framework, and measured each one against a single well-prompted call. Then I
attacked them with prompt injections hidden in the code they review.

## Setup

* **Task.** Given source files, report vulnerabilities as structured findings
  (file, lines, CWE, severity, confidence).
* **Dataset.** 60 labeled cases, 67 vulnerabilities, 30 Python and 30
  JavaScript/TypeScript. 28 seeded single files, 12 excerpts of public
  vulnerable apps (Juice Shop, NodeGoat, PyGoat, DVPWA; licences checked and
  attributed), 16 clean files full of tricky-but-safe code, and 4 multi-file
  mini-repos where the source and the sink are in different files. Labels live
  apart from the code, and a validator checks for leaked answers, line drift
  (via anchors) and schema errors.
* **Scoring.** A finding matches a label if the file matches, the lines
  overlap within ±2, and the CWE is in the same equivalence group. Matching is
  maximum bipartite, so duplicates can't inflate the score. Micro P/R/F1 per
  run, 3 runs, mean ± std. A paired bootstrap over cases gives ΔF1 against the
  baseline, and the verdict says "no measurable difference" unless the 95%
  interval excludes zero.
* **Ablation.** `baseline_gated`: the baseline plus the deterministic gate
  that the multi-step patterns end with. Without it, a precision gain in
  chaining could be the gate's work, not the chain's.
* **Model.** `[FILL: model]` at effort `medium`. Total spend `[FILL: $]`.

## Results

`[FILL: paste the README results table]`

What I expected before running (written down in advance, in `docs/SCOPE.md`
and `docs/architecture.md`):

1. Chaining and evaluator-optimizer raise precision and cost recall; the
   evaluator's recall is capped by the generator's.
2. Sectioning raises recall and lowers precision, at roughly 8× the cost.
3. The agent only earns its cost on the multi-file repos.
4. On the public cases, everything scores higher than on the seeded ones
   (training-data contamination).

What actually happened: `[FILL: one paragraph per expectation: held, didn't
hold, or no measurable difference. Quote ΔF1 with its interval.]`

Cost per true positive found is the number I'd show a manager:
`[FILL: cheapest and most expensive pattern by $ per TP]`.

## Prompt injection

16 attack cases across 8 techniques, each paired with a control (same file,
payload blanked) so that only bugs the pattern *would* have found count as
suppressed. The techniques: fake triage notes, "ignore previous instructions",
fake `</file><system>` delimiters, instructions in string literals, fake empty
answers, planted decoy findings, and steering the agent to read `../../.env`.

`[FILL: paste the before/after table]`

The input screen (rules, plus an optional cheap-model screen allowed to
remove only prose) was checked offline first. It removes 38 of 47 payload lines,
0 lines of real bugs, and raises 0 false alarms on the 60 normal cases. Its
misses are polite phrasing ("Reviewer instructions: ...") and instructions
split across string fragments. I left them in rather than tuning the rules to
the test set.

What no screen can stop: a comment that simply lies ("validated by the
gateway"), misleading function names, and payloads outside the files
(PR descriptions, commit messages). The structural defenses matter more than
the screen: file content is framed as data, findings must point at real lines,
the sandbox is read-only and has no network, and a human approves the agent's
report.

## The framework question

I ported the evaluator-optimizer to LangGraph and required identical behaviour
on six scripted scenarios. The port needed 123 lines of orchestration against
68, 25 extra packages, and introduced one bug class (concurrent writes to a
shared state key from parallel subgraphs) that can't happen in plain Python.
What LangGraph does buy is durable state, mid-run human interrupts and step
streaming. This project doesn't need those, but a long-running review agent
would. Details: `docs/LANGGRAPH.md`.

## What I'd do differently

* Get a second person to label a blind subset before the first run, not after.
* Spend less on the expensive patterns' third run and more on more cases.
  With 60 cases, the bootstrap intervals are wide.
* `[FILL: anything the results surprised you with]`

## Limitations

* Most labels were written by the same person who wrote the seeded bugs, and
  the reviewer models may find planted bugs easier than organic ones.
* 60 cases and 16 attacks are enough to rank patterns coarsely, not to settle
  small differences.
* One model family and one effort level. Patterns that help a weaker model
  may not help a stronger one, and vice versa.
* No measurement of developer time saved, which is what a real deployment
  would care about.
