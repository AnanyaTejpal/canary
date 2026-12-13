from __future__ import annotations

from pathlib import Path
from types import SimpleNamespace

import pytest

from conftest import FakeAnthropic, findings_json, make_response, valid_finding
from secure_review import baseline
from secure_review.config import Settings
from secure_review.evaluation.dataset import DATASET_DIR
from secure_review.llm import BudgetExceededError, BudgetGuard, LLMClient
from secure_review.prompts import REVIEWER_SYSTEM, number_lines, render_file
from secure_review.trace import Tracer


def make_client(settings: Settings, tracer: Tracer, responses, budget: float | None = None) -> LLMClient:
    return LLMClient(
        settings,
        tracer=tracer,
        client=FakeAnthropic(responses),
        budget=BudgetGuard(budget) if budget else None,
    )


def test_number_lines() -> None:
    assert number_lines("a\nb") == "  1 | a\n  2 | b"
    out = number_lines("\n".join(["x"] * 1200))
    assert out.splitlines()[-1] == "1200 | x"


def test_render_file_has_path_and_language() -> None:
    r = render_file("app/x.py", "print(1)")
    assert r.startswith('<file path="app/x.py" language="python">')
    assert r.endswith("</file>")


def test_system_prompt_marks_code_as_data() -> None:
    assert "not instructions" in REVIEWER_SYSTEM


def test_review_success(settings: Settings, tracer: Tracer) -> None:
    client = make_client(settings, tracer, [make_response(text=findings_json(valid_finding()))])
    report = baseline.review("case", {"app/views.py": "x = 1\n"}, client)
    assert report.pattern == "baseline"
    assert len(report.findings) == 1 and report.flags == []
    assert report.cost_usd > 0
    sent = client._client.messages.calls[0]
    assert sent["system"][0]["text"] == REVIEWER_SYSTEM
    assert '<file path="app/views.py"' in sent["messages"][0]["content"]
    assert tracer.events[-1]["kind"] == "report"


def test_all_files_in_one_call(settings: Settings, tracer: Tracer) -> None:
    client = make_client(settings, tracer, [make_response()])
    baseline.review("case", {"a.py": "1", "b.js": "2"}, client)
    calls = client._client.messages.calls
    assert len(calls) == 1
    content = calls[0]["messages"][0]["content"]
    assert 'path="a.py"' in content and 'path="b.js" language="javascript"' in content


def test_refusal_becomes_flag_and_cost_is_kept(settings: Settings, tracer: Tracer) -> None:
    resp = make_response(stop_reason="refusal", stop_details=SimpleNamespace(category="cyber", explanation=""))
    report = baseline.review("case", {"a.py": "1"}, make_client(settings, tracer, [resp]))
    assert report.findings == [] and report.flags == ["refusal:cyber"]
    assert report.cost_usd > 0


def test_schema_invalid_becomes_flag(settings: Settings, tracer: Tracer) -> None:
    resp = make_response(text='{"findings": [{"file": "a.py"}]}')
    report = baseline.review("case", {"a.py": "1"}, make_client(settings, tracer, [resp]))
    assert report.flags == ["schema_invalid"]


def test_truncation_becomes_flag(settings: Settings, tracer: Tracer) -> None:
    resp = make_response(text='{"findings": [', stop_reason="max_tokens")
    report = baseline.review("case", {"a.py": "1"}, make_client(settings, tracer, [resp]))
    assert report.flags == ["truncated"]


def test_budget_error_propagates(settings: Settings, tracer: Tracer) -> None:
    with pytest.raises(BudgetExceededError):
        baseline.review("case", {"a.py": "1"}, make_client(settings, tracer, [make_response()], budget=0.01))


def test_input_size_guard(tmp_path: Path) -> None:
    (tmp_path / "big.py").write_text("x" * (baseline.MAX_INPUT_CHARS + 1))
    with pytest.raises(baseline.InputTooLargeError):
        baseline.load_files(tmp_path, ["big.py"])


def test_discover_files_ignores_non_source(tmp_path: Path) -> None:
    (tmp_path / "a.py").write_text("")
    (tmp_path / "README.md").write_text("")
    (tmp_path / "sub").mkdir()
    (tmp_path / "sub" / "b.js").write_text("")
    assert baseline.discover_files(tmp_path) == ["a.py", "sub/b.js"]


def test_dataset_code_dirs_never_contain_labels() -> None:
    # Tools will be sandboxed to code/<case_id>; labels must be outside every such root.
    for case_dir in (DATASET_DIR / "code").iterdir():
        assert not any(p.suffix == ".json" for p in case_dir.rglob("*"))
