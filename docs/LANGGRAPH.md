# The evaluator-optimizer in LangGraph: what a framework buys

Part 9 ports one pattern, the evaluator-optimizer from Part 5, to LangGraph
1.3.3. The question is not "can LangGraph do it" (it can) but "what does the
framework add or remove, compared with the plain-Python version I already have
and understand?"

## What was ported, and what wasn't

Ported: the **orchestration**. That covers generating proposals, fanning out
one refinement loop per proposal, the evaluate, revise, re-evaluate loop with a
round cap, and collecting the outcomes.

Not ported, on purpose: prompts, the LLM wrapper (budget guard, tracing,
refusal handling, fallbacks), the gate, the schema. The nodes call the same
`evaluate()` and `revise()` functions as `patterns/evaluator.py`. That keeps the
comparison honest: any difference in behaviour comes from orchestration alone.
It also means no LangChain chat-model classes are involved; LangGraph is used
as a state machine runner only.

## The graph (drawn by LangGraph: `make mermaid`)

```mermaid
graph TD;
	__start__([<p>__start__</p>]):::first
	generate(generate)
	finalize(finalize)
	__end__([<p>__end__</p>]):::last
	__start__ --> generate;
	generate -.-> finalize;
	generate -.-> refine\3a__start__;
	refine\3arecord --> finalize;
	finalize --> __end__;
	subgraph refine
	refine\3a__start__(<p>__start__</p>)
	refine\3aevaluate(evaluate)
	refine\3arevise_finding(revise_finding)
	refine\3arecord(record)
	refine\3a__start__ --> refine\3aevaluate;
	refine\3aevaluate -.-> refine\3arecord;
	refine\3aevaluate -.-> refine\3arevise_finding;
	refine\3arevise_finding -.-> refine\3aevaluate;
	refine\3arevise_finding -.-> refine\3arecord;
	end
```

## Parity

`tests/test_langgraph_port.py` runs both versions against the same scripted
model in six scenarios: confirm/reject/revise, unresolved after max rounds,
withdrawn on revision, no proposals, an evaluator refusal and a generator
refusal. It requires **identical findings, outcome counts, flags and number of
LLM calls**. A budget error must also propagate out of the graph unchanged. All
pass. In the eval, `--patterns evaluator,evaluator_langgraph` runs both on the
real dataset. With a live model they should match up to model nondeterminism;
a systematic difference would be an orchestration bug.

## Comparison

| | Plain Python (`patterns/evaluator.py`) | LangGraph (`langgraph_port/evaluator_graph.py`) |
|---|---|---|
| Orchestration code (non-blank, non-comment lines: loop + fan-out + collect) | 68 | 123 |
| Extra dependencies | 0 | 25 packages (`requirements-langgraph.lock`), including langchain-core and langsmith |
| Parallel fan-out | `ThreadPoolExecutor` | `Send` + a reducer on the shared key |
| Loop with a cap | a `for` loop | conditional edges + `recursion_limit` |
| Stack trace on a bug | your function | your function wrapped in Pregel task frames |
| Diagram | hand-drawn | generated from the code (above) |
| Pause / resume, human approval mid-run | would need to be built | checkpointer + `interrupt()`, built in |
| Streaming progress per step | would need to be built | `graph.stream()` |

The line counts come from an AST-based count of the orchestration functions
and state types only; prompts and the shared `evaluate`/`revise` are excluded
from both sides.

## The bug the framework introduced

The first version failed only when a file had **two or more** proposals:

```
InvalidUpdateError: At key 'code': Can receive only one value per step.
```

The subgraph state had a `code` key, as did the parent. A compiled subgraph used
as a node returns *every* key it shares with the parent. With N parallel `Send`
branches, N writes to a plain (non-reducer) key land in the same step. The
fix was to rename the subgraph's key so that only `outcomes`, which has an
`operator.add` reducer, is shared. The single-proposal tests passed. Only the
multi-proposal parity test caught it. This class of bug doesn't exist in the
plain version, because state there is ordinary local variables.

## Verdict

For this pattern, **plain Python wins**: half the orchestration code, no
dependencies, and failure modes I already understand. The graph is
nicer to *look at*, but the hand-written version is easier to *debug*.

LangGraph starts paying for itself when a workflow needs what it builds
in. That means **durable state** (resume a long agent run after a crash or a
deploy), **human-in-the-loop interrupts** in the middle of a run (rather than the
single end-of-run checkpoint in Part 6), and **step streaming** to a UI. If this
project's agent grew into a long-running service that pauses for human
approval of each finding, I would port the *agent* to LangGraph, not the
evaluator.

This matches the advice in "Building effective agents": start with plain
API calls, and adopt a framework when you need what it gives you, not by
default. The comparison above is the evidence for that in this codebase.
