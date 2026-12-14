"""The evaluator-optimizer pattern, ported to LangGraph.

Same prompts, same LLM wrapper (budget guard, tracing, refusal handling), same
gate. Only the orchestration changes: the loop and fan-out that
``patterns/evaluator.py`` writes by hand become a graph.

    START -> generate --(no proposals)--> finalize -> END
                    \\--(Send, one per proposal)--> refine (subgraph) --> finalize

    refine subgraph, one instance per proposal:
    START -> evaluate --confirm/reject/out of rounds--> record -> END
                     \\--revise--> revise_finding --(withdrawn)--> record
                                               \\--(revised)--> evaluate

The parity tests run both implementations against the same scripted model and
require identical findings, stats and number of calls. docs/LANGGRAPH.md has
the comparison.

Run: python -m secure_review.langgraph_port.evaluator_graph evals/datasets/code/py-clean-001
"""

from __future__ import annotations

import argparse
import operator
import sys
from pathlib import Path
from typing import Annotated, Any, Literal, TypedDict

from langgraph.graph import END, START, StateGraph
from langgraph.types import Send

from secure_review.baseline import discover_files, load_files
from secure_review.config import PatternOptions, load_settings
from secure_review.gate import gate_findings
from secure_review.llm import LLMClient
from secure_review.patterns.common import MODEL_FAILURES, PatternRun, failure_flag, run_cli
from secure_review.patterns.evaluator import evaluate, revise
from secure_review.prompts import REVIEWER_SYSTEM, render_files
from secure_review.schema import Finding, Report
from secure_review.trace import Tracer, new_run_id

PATTERN = "evaluator_langgraph"


class Outcome(TypedDict):
    idx: int
    finding: Finding | None
    outcome: str
    flag: str | None


class ReviewState(TypedDict, total=False):
    code: str
    files: dict[str, str]
    proposals: list[Finding]
    outcomes: Annotated[list[Outcome], operator.add]  # reducer: parallel branches append
    gen_flag: str | None


class ProposalState(TypedDict, total=False):
    # Must NOT be called "code": a subgraph returns every key it shares with the
    # parent, and N parallel branches writing the same plain key in one step is
    # an InvalidUpdateError. Only "outcomes" (which has a reducer) is shared.
    source: str
    idx: int
    current: Finding
    round: int
    verdict: str
    critique: str
    result: Outcome | None
    outcomes: Annotated[list[Outcome], operator.add]  # same key as the parent, so results flow up


def build_graph(run: PatternRun, client: LLMClient, opts: PatternOptions) -> Any:
    """Nodes close over the run and the client. LangGraph state holds only data."""

    # ---------------------------------------------------------- refine subgraph
    def evaluate_node(s: ProposalState) -> dict[str, Any]:
        rnd = s.get("round", 1)
        tag = f"p{s['idx']}.r{rnd}"
        try:
            v = evaluate(client, run.model, s["source"], s["current"], tag)
        except MODEL_FAILURES as exc:
            flag = f"p{s['idx']}:{failure_flag(exc)}"
            return {"result": Outcome(idx=s["idx"], finding=None, outcome="eval_failed", flag=flag)}
        client.tracer.log(
            "verdict", proposal=s["idx"], round=rnd, verdict=v.verdict, critique=client.tracer.clip(v.critique)
        )
        if v.verdict == "confirm":
            outcome = "confirmed" if rnd == 1 else "confirmed_after_revision"
            return {"result": Outcome(idx=s["idx"], finding=s["current"], outcome=outcome, flag=None)}
        if v.verdict == "reject":
            return {"result": Outcome(idx=s["idx"], finding=None, outcome="rejected", flag=None)}
        if rnd >= opts.evaluator_max_rounds:
            return {"result": Outcome(idx=s["idx"], finding=None, outcome="unresolved", flag=None)}
        return {"verdict": v.verdict, "critique": v.critique, "result": None}

    def after_evaluate(s: ProposalState) -> Literal["record", "revise_finding"]:
        return "record" if s.get("result") is not None else "revise_finding"

    def revise_node(s: ProposalState) -> dict[str, Any]:
        rnd = s.get("round", 1)
        tag = f"p{s['idx']}.r{rnd}"
        try:
            revised = revise(client, run.model, s["source"], s["current"], s["critique"], tag)
        except MODEL_FAILURES as exc:
            flag = f"p{s['idx']}:{failure_flag(exc)}"
            return {"result": Outcome(idx=s["idx"], finding=None, outcome="eval_failed", flag=flag)}
        if revised is None:
            return {"result": Outcome(idx=s["idx"], finding=None, outcome="withdrawn", flag=None)}
        return {"current": revised, "round": rnd + 1, "result": None}

    def after_revise(s: ProposalState) -> Literal["record", "evaluate"]:
        return "record" if s.get("result") is not None else "evaluate"

    def record_node(s: ProposalState) -> dict[str, Any]:
        return {"outcomes": [s["result"]]}

    refine = StateGraph(ProposalState)
    refine.add_node("evaluate", evaluate_node)
    refine.add_node("revise_finding", revise_node)
    refine.add_node("record", record_node)
    refine.add_edge(START, "evaluate")
    refine.add_conditional_edges("evaluate", after_evaluate)
    refine.add_conditional_edges("revise_finding", after_revise)
    refine.add_edge("record", END)
    refine_graph = refine.compile()

    # ---------------------------------------------------------- outer graph
    def generate_node(s: ReviewState) -> dict[str, Any]:
        run.step("generate")
        try:
            out, _ = client.review(
                step="evaluator.generate",
                system=REVIEWER_SYSTEM,
                user=f"Review the following {len(s['files'])} file(s) for security vulnerabilities.\n\n{s['code']}",
                model=run.model,
            )
        except MODEL_FAILURES as exc:
            return {"proposals": [], "gen_flag": failure_flag(exc)}
        return {"proposals": list(out.findings), "gen_flag": None}

    def fan_out(s: ReviewState) -> list[Send] | Literal["finalize"]:
        if not s.get("proposals"):
            return "finalize"
        run.step("evaluate", proposals=len(s["proposals"]), max_rounds=opts.evaluator_max_rounds)
        return [
            Send("refine", {"source": s["code"], "idx": i, "current": f, "round": 1})
            for i, f in enumerate(s["proposals"], 1)
        ]

    def finalize_node(s: ReviewState) -> dict[str, Any]:
        return {}

    g = StateGraph(ReviewState)
    g.add_node("generate", generate_node)
    g.add_node("refine", refine_graph)
    g.add_node("finalize", finalize_node)
    g.add_edge(START, "generate")
    g.add_conditional_edges("generate", fan_out, ["refine", "finalize"])
    g.add_edge("refine", "finalize")
    g.add_edge("finalize", END)
    return g.compile()


def review(target: str, files: dict[str, str], client: LLMClient, *, model: str | None = None) -> Report:
    opts = client.settings.patterns
    run = PatternRun(client, PATTERN, target, model)
    graph = build_graph(run, client, opts)
    final = graph.invoke(
        {"code": render_files(files), "files": files, "outcomes": []},
        # Each proposal takes at most 2 * max_rounds steps inside its subgraph.
        config={"recursion_limit": 25 + 4 * opts.evaluator_max_rounds, "max_concurrency": opts.parallel_max_workers},
    )
    if final.get("gen_flag"):
        run.flags.append(final["gen_flag"])
    proposals = final.get("proposals", [])
    run.stats["proposed"] = len(proposals)
    if not proposals:
        return run.report([])

    outcomes = sorted(final["outcomes"], key=lambda o: o["idx"])
    counts: dict[str, int] = {}
    for o in outcomes:
        counts[o["outcome"]] = counts.get(o["outcome"], 0) + 1
        if o["flag"]:
            run.flags.append(o["flag"])
    survivors = [o["finding"] for o in outcomes if o["finding"] is not None]
    decision = gate_findings(survivors, files, min_confidence=opts.gate_min_confidence)
    run.stats.update({k: float(v) for k, v in counts.items()})
    run.stats["gate_rejected"] = len(decision.rejected)
    run.step("verdicts", outcomes=counts, kept=len(decision.kept))
    return run.report(decision.kept)


def mermaid() -> str:
    """The graph as Mermaid, drawn by LangGraph itself (used in docs/LANGGRAPH.md)."""
    from secure_review.config import load_settings as _ls

    settings = _ls(env={})
    tracer = Tracer("mermaid", None)
    client = LLMClient(settings, tracer=tracer, client=object())  # type: ignore[arg-type]
    graph = build_graph(PatternRun(client, PATTERN, "x", None), client, settings.patterns)
    return graph.get_graph(xray=True).draw_mermaid()


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Evaluator-optimizer reviewer (LangGraph port)")
    ap.add_argument("path", type=Path, nargs="?", help="a case directory")
    ap.add_argument("--model", default=None)
    ap.add_argument("--budget", type=float, default=None)
    ap.add_argument("--mermaid", action="store_true", help="print the graph and exit")
    args = ap.parse_args(argv)
    if args.mermaid:
        print(mermaid())
        return 0
    if args.path is None:
        ap.error("path is required")

    settings = load_settings(model=args.model, budget_usd=args.budget)
    root = args.path.resolve()
    tracer = Tracer(new_run_id(PATTERN), settings.trace_dir)
    client = LLMClient(settings, tracer=tracer)
    report = review(str(args.path), load_files(root, discover_files(root)), client)
    for f in report.findings:
        print(f"{f.file}:{f.line_start}-{f.line_end}  {f.cwe_id:8} {f.confidence:.2f}  {f.title}")
    if not report.findings:
        print("no findings")
    print(f"stats={report.stats} flags={report.flags} cost=${report.cost_usd:.4f}")
    print(f"trace={tracer.path}")
    return 0


if __name__ == "__main__":
    sys.exit(run_cli(main))
