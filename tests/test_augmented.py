from __future__ import annotations

from pathlib import Path
from types import SimpleNamespace

import pytest

from conftest import FakeAnthropic, findings_json, make_response, valid_finding
from secure_review.config import Settings
from secure_review.llm import BudgetExceededError, BudgetGuard, LLMClient
from secure_review.patterns import augmented
from secure_review.trace import Tracer


def tool_use(name: str, inp: dict, id: str = "tu_1") -> SimpleNamespace:
    return SimpleNamespace(type="tool_use", id=id, name=name, input=inp)


def tool_turn(*blocks: SimpleNamespace) -> SimpleNamespace:
    return make_response(text="", stop_reason="tool_use", extra_blocks=list(blocks))


@pytest.fixture
def repo(tmp_path: Path) -> Path:
    (tmp_path / "app").mkdir()
    (tmp_path / "app" / "views.py").write_text("from .db import q\n\ndef h(x):\n    return q(x)\n")
    (tmp_path / "app" / "db.py").write_text("def q(x):\n    return conn.execute('SELECT ' + x)\n")
    return tmp_path


def run(settings: Settings, tracer: Tracer, repo: Path, responses, **kw):
    client = LLMClient(settings, tracer=tracer, client=FakeAnthropic(responses), budget=kw.pop("budget", None))
    files = {"app/views.py": (repo / "app" / "views.py").read_text()}
    return augmented.review("case", repo, files, client, **kw), client


def test_no_tools_needed(settings: Settings, tracer: Tracer, repo: Path) -> None:
    report, client = run(settings, tracer, repo, [make_response(text=findings_json())])
    assert report.findings == [] and report.flags == []
    assert report.stats["tool_calls"] == 0 and report.stats["llm_calls"] == 1
    call = client._client.messages.calls[0]
    assert {t["name"] for t in call["tools"]} == {"list_files", "read_file", "lookup_cwe"}
    assert call["output_config"]["format"]["type"] == "json_schema"


def test_tool_loop_reads_other_file(settings: Settings, tracer: Tracer, repo: Path) -> None:
    finding = valid_finding(file="app/views.py", line_start=3, line_end=4)
    responses = [
        tool_turn(tool_use("read_file", {"path": "/repo/app/db.py", "start_line": 1, "end_line": -1})),
        make_response(text=findings_json(finding)),
    ]
    report, client = run(settings, tracer, repo, responses)
    assert len(report.findings) == 1
    calls = client._client.messages.calls
    assert len(calls) == 2
    second_msgs = calls[1]["messages"]
    # assistant turn appended unchanged, then ONE user message with the tool result
    assert second_msgs[1]["role"] == "assistant"
    assert any(getattr(b, "type", None) == "thinking" for b in second_msgs[1]["content"])
    result_block = second_msgs[2]["content"][0]
    assert result_block["tool_use_id"] == "tu_1" and not result_block["is_error"]
    assert "SELECT" in result_block["content"]
    assert report.stats["tool_calls"] == 1
    assert any(e["kind"] == "tool_call" for e in tracer.events)


def test_parallel_tool_calls_return_in_one_message(settings: Settings, tracer: Tracer, repo: Path) -> None:
    responses = [
        tool_turn(
            tool_use("lookup_cwe", {"cwe_id": "CWE-89"}, id="a"),
            tool_use("list_files", {"path": "/repo"}, id="b"),
        ),
        make_response(text=findings_json()),
    ]
    _, client = run(settings, tracer, repo, responses)
    results = client._client.messages.calls[1]["messages"][2]["content"]
    assert [r["tool_use_id"] for r in results] == ["a", "b"]


def test_sandbox_violation_is_returned_as_error_and_counted(settings: Settings, tracer: Tracer, repo: Path) -> None:
    responses = [
        tool_turn(tool_use("read_file", {"path": "/repo/../../etc/passwd", "start_line": 1, "end_line": -1})),
        make_response(text=findings_json()),
    ]
    report, client = run(settings, tracer, repo, responses)
    result_block = client._client.messages.calls[1]["messages"][2]["content"][0]
    assert result_block["is_error"] and result_block["content"].startswith("Refused")
    assert report.stats["sandbox_violations"] == 1
    assert report.flags == []  # a refused call is not a model failure


def test_iteration_cap_forces_final_answer(settings: Settings, tracer: Tracer, repo: Path) -> None:
    looping = [tool_turn(tool_use("list_files", {"path": "/repo"}, id=f"t{i}")) for i in range(3)]
    responses = [*looping, make_response(text=findings_json())]
    report, client = run(settings, tracer, repo, responses, max_iterations=3)
    calls = client._client.messages.calls
    assert len(calls) == 4  # 3 capped turns + 1 forced final
    assert calls[-1]["tool_choice"] == {"type": "none"}
    assert "tool_choice" not in calls[0]
    # the tool call made on the last allowed turn was NOT executed
    assert calls[-1]["messages"][-1]["content"][0]["content"].startswith("Iteration limit reached")
    assert report.stats["tool_calls"] == 2
    assert report.flags == ["max_iterations"]


def test_refusal_mid_loop_flags(settings: Settings, tracer: Tracer, repo: Path) -> None:
    responses = [
        tool_turn(tool_use("list_files", {"path": "/repo"})),
        make_response(stop_reason="refusal", stop_details=SimpleNamespace(category="cyber", explanation="")),
    ]
    report, _ = run(settings, tracer, repo, responses)
    assert report.flags == ["refusal:cyber"] and report.findings == []


def test_budget_stops_loop(settings: Settings, tracer: Tracer, repo: Path) -> None:
    responses = [tool_turn(tool_use("list_files", {"path": "/repo"})) for _ in range(5)]
    with pytest.raises(BudgetExceededError):
        run(settings, tracer, repo, responses, budget=BudgetGuard(0.34))
