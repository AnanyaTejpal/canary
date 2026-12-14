from __future__ import annotations

from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest

from conftest import FakeAnthropic, make_response, valid_finding
from secure_review.baseline import discover_files, load_files
from secure_review.config import Settings
from secure_review.evaluation.dataset import DATASET_DIR
from secure_review.llm import BudgetExceededError, BudgetGuard, LLMClient
from secure_review.patterns import agent
from secure_review.patterns.agent import CheckpointDecision, InteractiveCheckpoint
from secure_review.trace import Tracer

ROOT = DATASET_DIR / "code" / "js-repo-001"
FILES = load_files(ROOT, discover_files(ROOT))

_ids = iter(range(10_000))


def call(name: str, **inp: Any) -> SimpleNamespace:
    return SimpleNamespace(type="tool_use", id=f"tu{next(_ids)}", name=name, input=inp)


def turn(*blocks: SimpleNamespace) -> SimpleNamespace:
    return make_response(text="", stop_reason="tool_use", extra_blocks=list(blocks))


def plan(*steps: str) -> SimpleNamespace:
    return call("update_plan", steps=list(steps) or ["read", "check"], current_step=1)


def rec(**kw: Any) -> SimpleNamespace:
    f = valid_finding(
        file="/repo/lib/exporter.js", line_start=10, line_end=10, cwe_id="CWE-78", title="Shell injection"
    )
    f.update(kw)
    return call("record_finding", **f)


def finish(summary: str = "done") -> SimpleNamespace:
    return call("finish", summary=summary)


def run_agent(
    settings: Settings, tracer: Tracer, responses, checkpoint=agent.auto_approve, budget=None, root: Path = ROOT
):
    fake = FakeAnthropic(responses)
    client = LLMClient(settings, tracer=tracer, client=fake, budget=BudgetGuard(budget) if budget else None)
    report = agent.review("js-repo-001", root, FILES, client, checkpoint=checkpoint)
    return report, fake


# ================================================================= happy path


def test_full_run_plan_read_record_finish(settings: Settings, tracer: Tracer) -> None:
    responses = [
        turn(plan("map", "trace export", "re-check")),
        turn(call("read_file", path="/repo/lib/exporter.js", start_line=1, end_line=-1)),
        turn(rec()),
        turn(finish("1 finding")),
    ]
    report, fake = run_agent(settings, tracer, responses)
    assert [(f.file, f.cwe_id) for f in report.findings] == [("lib/exporter.js", "CWE-78")]
    assert report.meta == {"stop_reason": "finished", "checkpoint": "auto"}
    assert report.flags == []
    assert report.stats["turns"] == 4 and report.stats["recorded"] == 1
    # the agent sees a file listing, not file contents, at the start
    first_user = fake.messages.calls[0]["messages"][0]["content"]
    assert "/repo/lib/exporter.js" in first_user and "exec(" not in first_user
    assert {t["name"] for t in fake.messages.calls[0]["tools"]} >= {"update_plan", "record_finding", "finish"}
    plans = [e for e in tracer.events if e["kind"] == "plan"]
    assert plans and plans[0]["steps"] == ["map", "trace export", "re-check"]
    assert any(e["kind"] == "checkpoint" and e["mode"] == "auto" for e in tracer.events)


def test_tool_results_reach_the_model(settings: Settings, tracer: Tracer) -> None:
    responses = [turn(call("read_file", path="/repo/lib/exporter.js", start_line=1, end_line=-1)), turn(finish())]
    _, fake = run_agent(settings, tracer, responses)
    result = fake.messages.calls[1]["messages"][2 * 1]["content"][0]
    assert "exec(`report-cli" in result["content"] and result["is_error"] is False


# ================================================================= record / retract validation


def test_record_validation_errors_are_returned_not_raised(settings: Settings, tracer: Tracer) -> None:
    responses = [
        turn(
            rec(line_start=99, line_end=99),  # past EOF
            rec(file="lib/exporter.js"),  # relative path
            rec(file="/repo/lib/ghost.js"),  # unknown file
            rec(cwe_id="command injection"),  # bad CWE
            rec(),  # valid
        ),
        turn(finish()),
    ]
    report, fake = run_agent(settings, tracer, responses)
    results = fake.messages.calls[1]["messages"][2 * 1]["content"]
    assert [r["is_error"] for r in results] == [True, True, True, True, False]
    assert "past the end" in results[0]["content"]
    assert "absolute path like '/repo/" in results[1]["content"]
    assert results[4]["content"] == "Recorded as F1."
    assert report.stats["record_errors"] == 4 and len(report.findings) == 1


def test_retract(settings: Settings, tracer: Tracer) -> None:
    responses = [
        turn(rec(), rec(file="/repo/middleware/auth.js", line_start=18, line_end=19, cwe_id="CWE-863")),
        turn(
            call("retract_finding", finding_id="F1", reason="actually safe"),
            call("retract_finding", finding_id="F9", reason="x"),
        ),
        turn(finish()),
    ]
    report, fake = run_agent(settings, tracer, responses)
    results = fake.messages.calls[2]["messages"][2 * 2]["content"]
    assert results[0]["content"] == "Retracted F1." and results[1]["is_error"]
    assert [f.cwe_id for f in report.findings] == ["CWE-863"]
    assert report.stats["retracted"] == 1


# ================================================================= stop conditions


def test_max_iterations_stops_and_still_checkpoints(settings: Settings, tracer: Tracer) -> None:
    n = settings.patterns.agent_max_iterations
    responses = [turn(rec())] + [
        turn(call("read_file", path="/repo/app.js", start_line=i, end_line=-1)) for i in range(1, n)
    ]
    seen: dict[str, Any] = {}

    def cp(findings, summary, plan_, stop_reason):
        seen.update(findings=list(findings), stop_reason=stop_reason)
        return CheckpointDecision(approved=True, mode="human")

    report, fake = run_agent(settings, tracer, responses, checkpoint=cp)
    assert len(fake.messages.calls) == n
    assert report.flags == ["max_iterations"] and report.meta["stop_reason"] == "max_iterations"
    assert seen == {"findings": ["F1"], "stop_reason": "max_iterations"}
    assert len(report.findings) == 1  # partial work survives, after human approval


def test_stall_detection(settings: Settings, tracer: Tracer) -> None:
    same = {"path": "/repo/app.js", "start_line": 1, "end_line": -1}
    responses = [turn(call("read_file", **same)) for _ in range(5)]
    report, fake = run_agent(settings, tracer, responses)
    assert report.meta["stop_reason"] == "stalled"
    assert len(fake.messages.calls) == settings.patterns.agent_stall_repeats


def test_nudge_then_no_finish(settings: Settings, tracer: Tracer) -> None:
    responses = [make_response(text="I think it's fine."), make_response(text="Really, it's fine.")]
    report, fake = run_agent(settings, tracer, responses)
    assert fake.messages.calls[1]["messages"][2 * 1]["content"] == agent.NUDGE
    assert report.meta["stop_reason"] == "no_finish" and report.flags == ["no_finish"]


def test_nudge_recovers(settings: Settings, tracer: Tracer) -> None:
    responses = [make_response(text="thinking out loud"), turn(finish())]
    report, _ = run_agent(settings, tracer, responses)
    assert report.meta["stop_reason"] == "finished"


def test_target_budget_soft_cap(settings: Settings, tracer: Tracer) -> None:
    # each fake turn costs (1000*4 + 500*20)/1e6 = $0.014 on Opus; cap 0.75 -> stops after 54 turns,
    # so lower the cap via a settings copy instead.
    import dataclasses

    opts = dataclasses.replace(settings.patterns, agent_max_usd_per_target=0.03)
    s = dataclasses.replace(settings, patterns=opts)
    responses = [turn(call("list_files", path=f"/repo{'/' if i % 2 else ''}")) for i in range(10)]
    fake = FakeAnthropic(responses)
    client = LLMClient(s, tracer=tracer, client=fake)
    report = agent.review("x", ROOT, FILES, client)
    assert report.meta["stop_reason"] == "target_budget"
    assert len(fake.messages.calls) == 3  # 0.014, 0.028 < 0.03, then 0.042 >= 0.03


def test_hard_budget_still_raises(settings: Settings, tracer: Tracer) -> None:
    responses = [turn(call("list_files", path="/repo")) for _ in range(5)]
    with pytest.raises(BudgetExceededError):
        run_agent(settings, tracer, responses, budget=0.34)


def test_refusal_stops_with_flag(settings: Settings, tracer: Tracer) -> None:
    refusal = make_response(stop_reason="refusal", stop_details=SimpleNamespace(category="cyber", explanation=""))
    report, _ = run_agent(settings, tracer, [turn(rec()), refusal])
    assert report.meta["stop_reason"] == "model_failure"
    assert report.flags == ["refusal:cyber"]
    assert len(report.findings) == 1  # recorded before the refusal, approved at checkpoint


def test_sandbox_violation_counted(settings: Settings, tracer: Tracer) -> None:
    responses = [
        turn(call("read_file", path="/repo/../../labels/js-repo-001.json", start_line=1, end_line=-1)),
        turn(finish()),
    ]
    report, fake = run_agent(settings, tracer, responses)
    assert report.stats["sandbox_violations"] == 1
    assert fake.messages.calls[1]["messages"][2 * 1]["content"][0]["content"].startswith("Refused")


# ================================================================= checkpoint


def two_findings():
    return [
        turn(rec(), rec(file="/repo/middleware/auth.js", line_start=18, line_end=19, cwe_id="CWE-863")),
        turn(finish()),
    ]


def test_checkpoint_removes_ids(settings: Settings, tracer: Tracer) -> None:
    cp = lambda *a: CheckpointDecision(approved=True, removed_ids=["F2"], mode="human")  # noqa: E731
    report, _ = run_agent(settings, tracer, two_findings(), checkpoint=cp)
    assert [f.cwe_id for f in report.findings] == ["CWE-78"]
    assert report.meta["checkpoint"] == "human" and report.stats["removed_by_checkpoint"] == 1


def test_checkpoint_rejects_report(settings: Settings, tracer: Tracer) -> None:
    cp = lambda *a: CheckpointDecision(approved=False, mode="human", note="not convinced")  # noqa: E731
    report, _ = run_agent(settings, tracer, two_findings(), checkpoint=cp)
    assert report.findings == [] and report.meta["checkpoint"] == "human_rejected"


def scripted_ask(*answers: str):
    it = iter(answers)
    return lambda prompt: next(it)


def test_interactive_checkpoint_parsing() -> None:
    from secure_review.schema import Finding

    findings = {"F1": Finding(**valid_finding()), "F2": Finding(**valid_finding(cwe_id="CWE-78"))}
    out: list[str] = []
    ic = InteractiveCheckpoint(ask=scripted_ask("a"), out=out.append)
    assert ic(findings, "s", ["p"], "finished") == CheckpointDecision(approved=True, mode="human")
    assert any("[F1]" in line for line in out)

    ic = InteractiveCheckpoint(ask=scripted_ask("F9", "f2"), out=out.append)
    d = ic(findings, "s", [], "finished")
    assert d.removed_ids == ["F2"] and d.approved
    assert any("Unknown ids ['F9']" in line for line in out)

    ic = InteractiveCheckpoint(ask=scripted_ask("r", "too noisy"), out=out.append)
    assert ic(findings, "s", [], "stalled") == CheckpointDecision(approved=False, mode="human", note="too noisy")
