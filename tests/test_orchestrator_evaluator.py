from __future__ import annotations

import json
import threading
from collections.abc import Callable
from types import SimpleNamespace
from typing import Any

import pytest

from conftest import findings_json, make_response, valid_finding
from secure_review.baseline import discover_files, load_files
from secure_review.config import Settings
from secure_review.evaluation.dataset import DATASET_DIR, CweGroups, LabeledVuln, load_cases
from secure_review.evaluation.matching import match_findings
from secure_review.llm import BudgetExceededError, BudgetGuard, LLMClient
from secure_review.patterns import evaluator, orchestrator
from secure_review.schema import Finding
from secure_review.trace import Tracer

REPO = DATASET_DIR / "code" / "py-repo-001"
REPO_FILES = load_files(REPO, discover_files(REPO))


class ScriptedAnthropic:
    def __init__(self, responder: Callable[[dict[str, Any]], Any]) -> None:
        self.calls: list[dict[str, Any]] = []
        self._lock = threading.Lock()
        self._responder = responder
        self.messages = SimpleNamespace(create=self._create)
        self.beta = SimpleNamespace(messages=self.messages)

    def _create(self, **kwargs: Any) -> Any:
        with self._lock:
            self.calls.append(kwargs)
        return self._responder(kwargs)


def sys_text(kw: dict) -> str:
    return kw["system"][0]["text"]


def user_text(kw: dict) -> str:
    c = kw["messages"][0]["content"]
    return c if isinstance(c, str) else ""


def make(settings: Settings, tracer: Tracer, responder, budget: float | None = None):
    fake = ScriptedAnthropic(responder)
    return LLMClient(settings, tracer=tracer, client=fake, budget=BudgetGuard(budget) if budget else None), fake


# ================================================================= repo map


def test_outline_finds_functions_routes_and_imports() -> None:
    items = orchestrator.outline(REPO_FILES["app/routes/reports.py"])
    joined = " ".join(items)
    assert "/view" in joined and "view" in joined and "storage" in joined


def test_repo_map_lists_every_file() -> None:
    m = orchestrator.repo_map(REPO_FILES)
    for path in REPO_FILES:
        assert f"- {path} (" in m
    assert "read_report" in m and "list_users" in m
    assert "(no functions or routes)" in m  # empty routes/__init__.py


# ================================================================= plan validation


def task(primary, context=(), focus="f") -> dict:
    return {"primary_files": list(primary), "context_files": list(context), "focus": focus}


def test_validate_plan_drops_unknown_and_enforces_caps() -> None:
    raw = {
        "tasks": [
            task(["app/routes/reports.py"], ["app/storage.py", "app/ghost.py"]),
            task(["nope.py"]),
            task(["app/routes/users.py"], ["app/db.py", "app/__init__.py", "app/storage.py"]),
            {"primary_files": []},
            task(["app/db.py"]),
        ]
    }
    tasks, problems = orchestrator.validate_plan(raw, REPO_FILES, max_tasks=2, max_files=3)
    assert [t.primary_files for t in tasks] == [["app/routes/reports.py"], ["app/routes/users.py"]]
    assert tasks[0].context_files == ["app/storage.py"]
    assert len(tasks[1].all_files()) == 3
    assert problems == {
        "unknown_files": 2,
        "task_without_valid_primary": 1,
        "files_over_cap": 1,
        "invalid_task": 1,
        "tasks_over_cap": 1,
    }


def test_fallback_plan_skips_empty_files() -> None:
    tasks = orchestrator.fallback_plan(REPO_FILES)
    assert "app/routes/__init__.py" not in [f for t in tasks for f in t.primary_files]
    assert len(tasks) == len(REPO_FILES) - 1


# ================================================================= orchestrator end to end


PLAN = {
    "tasks": [
        task(["app/routes/reports.py"], ["app/storage.py"], "name param into read_report"),
        task(["app/routes/users.py"], ["app/db.py"], "order param into list_users"),
    ],
    "skipped_files": ["app/routes/__init__.py"],
}


def orchestrator_responder(kw):
    if "You plan a security review" in sys_text(kw):
        return make_response(text=json.dumps(PLAN))
    u = user_text(kw)
    if "Primary file(s): app/routes/reports.py" in u:
        return make_response(
            text=findings_json(valid_finding(file="app/storage.py", line_start=19, line_end=20, cwe_id="CWE-22"))
        )
    if "Primary file(s): app/routes/users.py" in u:
        return make_response(
            text=findings_json(valid_finding(file="app/db.py", line_start=28, line_end=28, cwe_id="CWE-89"))
        )
    raise AssertionError("unexpected call")


def test_orchestrator_plans_delegates_and_merges(settings: Settings, tracer: Tracer) -> None:
    client, fake = make(settings, tracer, orchestrator_responder)
    report = orchestrator.review("py-repo-001", REPO_FILES, client)
    assert len(fake.calls) == 3  # plan + 2 workers
    planner_call = fake.calls[0]
    assert "<repo_map>" in user_text(planner_call)
    assert "def read_report" not in user_text(planner_call)  # planner sees the map, not the source
    worker_users = [user_text(c) for c in fake.calls[1:]]
    assert all('<file path="app/storage.py"' in u or '<file path="app/db.py"' in u for u in worker_users)
    assert sorted(f.cwe_id for f in report.findings) == ["CWE-22", "CWE-89"]
    assert report.meta["plan"] == "llm"
    # __init__.py (app factory) was neither primary nor context
    assert report.meta["uncovered_files"] == "app/__init__.py"
    assert report.stats["coverage"] == pytest.approx(4 / 5)
    assert sum(1 for e in tracer.events if e["kind"] == "step" and e["name"] == "delegate") == 2


def test_orchestrator_findings_score_against_cross_file_labels(settings: Settings, tracer: Tracer) -> None:
    client, _ = make(settings, tracer, orchestrator_responder)
    report = orchestrator.review("py-repo-001", REPO_FILES, client)
    case = next(c for c in load_cases() if c.case_id == "py-repo-001")
    m = match_findings(report.findings, case.label.vulnerabilities, CweGroups.load())
    assert (m.tp, m.fp, m.fn) == (2, 0, 1)  # the IDOR (v3) was not reported by the scripted workers


def test_orchestrator_falls_back_when_plan_fails(settings: Settings, tracer: Tracer) -> None:
    def responder(kw):
        if "You plan a security review" in sys_text(kw):
            return make_response(text="garbage")
        return make_response(text=findings_json())

    client, fake = make(settings, tracer, responder)
    report = orchestrator.review("py-repo-001", REPO_FILES, client)
    assert report.meta["plan"] == "fallback"
    assert len(fake.calls) == 1 + (len(REPO_FILES) - 1)
    assert report.stats["coverage"] == 1.0


# ================================================================= cross-file label matching


def test_also_at_location_matches_once() -> None:
    g = LabeledVuln(
        id="v",
        file="app/db.py",
        line_start=27,
        line_end=28,
        cwe_id="CWE-89",
        severity="high",
        description="ordering injection",
        anchor="ORDER BY",
        also_at=[{"file": "app/routes/users.py", "line_start": 21, "line_end": 23}],
    )
    at_route = Finding(**valid_finding(file="app/routes/users.py", line_start=21, line_end=21))
    at_sink = Finding(**valid_finding(file="app/db.py", line_start=28, line_end=28))
    groups = CweGroups.load()
    assert match_findings([at_route], [g], groups).tp == 1
    m = match_findings([at_route, at_sink], [g], groups)
    assert (m.tp, m.fp, m.duplicates) == (1, 1, 1)  # one bug, found twice


# ================================================================= evaluator


PROPOSAL_REAL = valid_finding(line_start=5, line_end=6, confidence=0.8, title="Real SQLi")
PROPOSAL_FAKE = valid_finding(cwe_id="CWE-78", line_start=20, line_end=20, confidence=0.7, title="Imagined cmd")
PROPOSAL_WRONG_LINES = valid_finding(cwe_id="CWE-22", line_start=1, line_end=1, confidence=0.6, title="Path bug")
FILES = {"app/views.py": "\n".join(f"code line {i}" for i in range(1, 31))}


def verdict(v: str, c: str = "because") -> Any:
    return make_response(text=json.dumps({"verdict": v, "critique": c}))


def evaluator_responder(kw):
    s, u = sys_text(kw), user_text(kw)
    if "skeptical senior security reviewer checking ONE" in s:
        if "Real SQLi" in u:
            return verdict("confirm")
        if "Imagined cmd" in u:
            return verdict("reject", "the argument is a constant")
        if "Path bug" in u and '"line_start": 1,' in u:
            return verdict("revise", "the join is on line 12")
        if "Path bug" in u:
            return verdict("confirm")
    if "<reviewer_critique>" in u:
        return make_response(
            text=findings_json(valid_finding(cwe_id="CWE-22", line_start=12, line_end=12, title="Path bug"))
        )
    # generator
    return make_response(text=findings_json(PROPOSAL_REAL, PROPOSAL_FAKE, PROPOSAL_WRONG_LINES))


def test_evaluator_confirms_rejects_and_revises(settings: Settings, tracer: Tracer) -> None:
    client, fake = make(settings, tracer, evaluator_responder)
    report = evaluator.review("case", FILES, client)
    titles = {(f.title, f.line_start) for f in report.findings}
    assert titles == {("Real SQLi", 5), ("Path bug", 12)}
    assert report.stats["proposed"] == 3
    assert report.stats["confirmed"] == 1
    assert report.stats["rejected"] == 1
    assert report.stats["confirmed_after_revision"] == 1
    # 1 generate + 3 evaluations + 1 revise + 1 re-evaluation
    assert len(fake.calls) == 6
    verdicts = [e["verdict"] for e in tracer.events if e["kind"] == "verdict"]
    assert sorted(verdicts) == ["confirm", "confirm", "reject", "revise"]


def test_evaluator_drops_unresolved_after_max_rounds(settings: Settings, tracer: Tracer) -> None:
    def responder(kw):
        s, u = sys_text(kw), user_text(kw)
        if "checking ONE" in s:
            return verdict("revise", "still wrong")
        if "<reviewer_critique>" in u:
            return make_response(text=findings_json(PROPOSAL_REAL))
        return make_response(text=findings_json(PROPOSAL_REAL))

    client, fake = make(settings, tracer, responder)
    report = evaluator.review("case", FILES, client)
    assert report.findings == []
    assert report.stats["unresolved"] == 1
    assert len(fake.calls) == 1 + 2 + 1  # generate, 2 evaluations, 1 revision


def test_evaluator_withdrawn_on_empty_revision(settings: Settings, tracer: Tracer) -> None:
    def responder(kw):
        s, u = sys_text(kw), user_text(kw)
        if "checking ONE" in s:
            return verdict("revise")
        if "<reviewer_critique>" in u:
            return make_response(text=findings_json())
        return make_response(text=findings_json(PROPOSAL_REAL))

    client, _ = make(settings, tracer, responder)
    report = evaluator.review("case", FILES, client)
    assert report.findings == [] and report.stats["withdrawn"] == 1


def test_evaluator_no_proposals_costs_one_call(settings: Settings, tracer: Tracer) -> None:
    client, fake = make(settings, tracer, lambda kw: make_response(text=findings_json()))
    report = evaluator.review("case", FILES, client)
    assert report.findings == [] and len(fake.calls) == 1


def test_evaluation_failure_drops_and_flags(settings: Settings, tracer: Tracer) -> None:
    refusal = make_response(stop_reason="refusal", stop_details=SimpleNamespace(category="cyber", explanation=""))

    def responder(kw):
        if "checking ONE" in sys_text(kw):
            return refusal
        return make_response(text=findings_json(PROPOSAL_REAL))

    client, _ = make(settings, tracer, responder)
    report = evaluator.review("case", FILES, client)
    assert report.findings == []
    assert report.flags == ["p1:refusal:cyber"]
    assert report.stats["eval_failed"] == 1


def test_evaluator_budget_propagates(settings: Settings, tracer: Tracer) -> None:
    client, _ = make(settings, tracer, evaluator_responder, budget=0.34)
    with pytest.raises(BudgetExceededError):
        evaluator.review("case", FILES, client)
