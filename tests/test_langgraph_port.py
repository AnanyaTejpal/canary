"""Parity: the LangGraph port must behave exactly like the hand-written evaluator.

Same scripted model, same inputs: same findings, same outcome counts, same
number of LLM calls, same flags, same budget behaviour."""

from __future__ import annotations

from types import SimpleNamespace
from typing import Any

import pytest

pytest.importorskip("langgraph")

from conftest import findings_json, make_response
from secure_review.config import Settings
from secure_review.langgraph_port import evaluator_graph
from secure_review.llm import BudgetExceededError
from secure_review.patterns import evaluator
from secure_review.trace import Tracer
from test_orchestrator_evaluator import (
    FILES,
    PROPOSAL_REAL,
    evaluator_responder,
    make,
    sys_text,
    user_text,
    verdict,
)


def always_revise(kw: dict[str, Any]) -> Any:
    if "checking ONE" in sys_text(kw):
        return verdict("revise", "still wrong")
    return make_response(text=findings_json(PROPOSAL_REAL))


def withdraw(kw: dict[str, Any]) -> Any:
    if "checking ONE" in sys_text(kw):
        return verdict("revise")
    if "<reviewer_critique>" in user_text(kw):
        return make_response(text=findings_json())
    return make_response(text=findings_json(PROPOSAL_REAL))


def nothing(kw: dict[str, Any]) -> Any:
    return make_response(text=findings_json())


def eval_refused(kw: dict[str, Any]) -> Any:
    if "checking ONE" in sys_text(kw):
        return make_response(stop_reason="refusal", stop_details=SimpleNamespace(category="cyber", explanation=""))
    return make_response(text=findings_json(PROPOSAL_REAL))


def gen_refused(kw: dict[str, Any]) -> Any:
    return make_response(stop_reason="refusal", stop_details=SimpleNamespace(category="cyber", explanation=""))


SCENARIOS = {
    "confirm_reject_revise": evaluator_responder,
    "unresolved": always_revise,
    "withdrawn": withdraw,
    "no_proposals": nothing,
    "eval_refused": eval_refused,
    "generator_refused": gen_refused,
}


def run_both(settings: Settings, responder: Any) -> tuple[Any, Any, int, int]:
    c1, f1 = make(settings, Tracer("a", None), responder)
    c2, f2 = make(settings, Tracer("b", None), responder)
    hand = evaluator.review("case", FILES, c1)
    graph = evaluator_graph.review("case", FILES, c2)
    return hand, graph, len(f1.calls), len(f2.calls)


@pytest.mark.parametrize("name", list(SCENARIOS))
def test_same_behaviour_as_hand_written(settings: Settings, name: str) -> None:
    hand, graph, n_hand, n_graph = run_both(settings, SCENARIOS[name])
    key = lambda f: (f.file, f.line_start, f.cwe_id, f.title)  # noqa: E731
    assert sorted(map(key, hand.findings)) == sorted(map(key, graph.findings))
    assert hand.stats == graph.stats
    assert sorted(hand.flags) == sorted(graph.flags)
    assert n_hand == n_graph
    assert graph.pattern == "evaluator_langgraph"


def test_budget_error_propagates_out_of_the_graph(settings: Settings, tracer: Tracer) -> None:
    client, _ = make(settings, tracer, evaluator_responder, budget=0.34)
    with pytest.raises(BudgetExceededError):
        evaluator_graph.review("case", FILES, client)


def test_mermaid_shows_the_loop() -> None:
    m = evaluator_graph.mermaid()
    assert "revise_finding" in m and "subgraph refine" in m


def test_registered_in_runner() -> None:
    from secure_review.evaluation.estimate import PLANS
    from secure_review.evaluation.runner import PATTERNS

    assert "evaluator_langgraph" in PATTERNS and "evaluator_langgraph" in PLANS
