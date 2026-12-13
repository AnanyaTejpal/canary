from __future__ import annotations

import json

import pytest

from conftest import FakeAnthropic, findings_json, make_response, valid_finding
from secure_review.config import Settings
from secure_review.gate import gate_findings
from secure_review.llm import LLMClient
from secure_review.patterns import chaining
from secure_review.schema import Finding
from secure_review.trace import Tracer

CODE = "\n".join(
    [
        "import sqlite3",  # 1
        "",  # 2
        "# helper",  # 3
        "def search(q):",  # 4
        "    sql = f\"SELECT * FROM t WHERE name = '{q}'\"",  # 5
        "    return conn.execute(sql)",  # 6
        "",  # 7
        "def other():",  # 8
        "    return 1",  # 9
    ]
)
FILES = {"app/views.py": CODE}


def F(**kw) -> Finding:
    return Finding(**valid_finding(**kw))


# ---------------------------------------------------------------- gate B (gate.py)


def test_gate_keeps_valid() -> None:
    d = gate_findings([F(line_start=5, line_end=6)], FILES, min_confidence=0.3)
    assert len(d.kept) == 1 and d.rejected == []


@pytest.mark.parametrize(
    "kw,reason",
    [
        ({"file": "app/other.py", "line_start": 5, "line_end": 6}, "unknown_file"),
        ({"line_start": 8, "line_end": 12}, "beyond_eof"),
        ({"line_start": 2, "line_end": 3}, "empty_range"),  # blank + comment only
        ({"line_start": 5, "line_end": 6, "confidence": 0.1}, "low_confidence"),
    ],
)
def test_gate_rejections(kw: dict, reason: str) -> None:
    d = gate_findings([F(**kw)], FILES, min_confidence=0.3)
    assert d.kept == [] and d.rejected[0][1] == reason


def test_gate_dedupes_same_group_keeps_highest_confidence() -> None:
    a = F(line_start=5, line_end=5, cwe_id="CWE-89", confidence=0.6)
    b = F(line_start=5, line_end=6, cwe_id="CWE-943", confidence=0.9)  # same group (sql_injection)
    d = gate_findings([a, b], FILES, min_confidence=0.3)
    assert d.kept == [b]
    assert d.counts() == {"duplicate": 1}


def test_gate_keeps_different_groups_on_same_lines() -> None:
    a = F(line_start=5, line_end=6, cwe_id="CWE-89")
    b = F(line_start=5, line_end=6, cwe_id="CWE-78")
    assert len(gate_findings([a, b], FILES, min_confidence=0.3).kept) == 2


def test_gate_keeps_non_overlapping_same_cwe() -> None:
    a = F(line_start=5, line_end=5)
    b = F(line_start=9, line_end=9)
    assert len(gate_findings([a, b], FILES, min_confidence=0.3).kept) == 2


# ---------------------------------------------------------------- gate A (candidates)


def cand(**kw) -> dict:
    c = {
        "file": "app/views.py",
        "name": "search",
        "line_start": 4,
        "line_end": 6,
        "suspected_cwe": "CWE-89",
        "reason": "r",
    }
    c.update(kw)
    return c


def test_gate_candidates() -> None:
    raw = [
        cand(),
        cand(file="nope.py"),
        cand(line_start=6, line_end=4),
        cand(line_end=99),
        {"file": "app/views.py"},  # malformed
        cand(name="second"),
        cand(name="third"),
    ]
    kept, rejected = chaining.gate_candidates(raw, FILES, max_candidates=2)
    assert [c.name for c in kept] == ["search", "second"]
    assert rejected == {"unknown_file": 1, "bad_range": 2, "invalid": 1, "over_cap": 1}


# ---------------------------------------------------------------- full chain


SUMMARY = json.dumps({"purpose": "search", "untrusted_inputs": ["q"], "security_relevant_operations": ["sql"]})


def client_with(settings: Settings, tracer: Tracer, responses) -> LLMClient:
    return LLMClient(settings, tracer=tracer, client=FakeAnthropic(responses))


def test_chain_happy_path_with_gate(settings: Settings, tracer: Tracer) -> None:
    good = valid_finding(line_start=5, line_end=6, confidence=0.9)
    dup = valid_finding(line_start=5, line_end=5, confidence=0.5)
    ghost = valid_finding(line_start=50, line_end=51)
    responses = [
        make_response(text=SUMMARY),
        make_response(text=json.dumps({"candidates": [cand()]})),
        make_response(text=findings_json(good, dup, ghost)),
    ]
    client = client_with(settings, tracer, responses)
    report = chaining.review("case", FILES, client)
    assert [f.line_start for f in report.findings] == [5]
    assert report.stats["gate_rejected"] == 2
    assert report.stats["llm_calls"] == 3
    steps = [e["name"] for e in tracer.events if e["kind"] == "step"]
    assert steps == ["summarize", "find_candidates", "gate_a", "analyze", "gate_b"]
    # step 3 receives the summary and the candidate regions
    analyze_prompt = client._client.messages.calls[2]["messages"][0]["content"]
    assert "<regions_to_analyse>" in analyze_prompt and '"name": "search"' in analyze_prompt


def test_chain_early_exit_saves_a_call(settings: Settings, tracer: Tracer) -> None:
    responses = [make_response(text=SUMMARY), make_response(text=json.dumps({"candidates": []}))]
    client = client_with(settings, tracer, responses)
    report = chaining.review("case", FILES, client)
    assert report.findings == [] and report.flags == []
    assert report.stats["early_exit"] == 1
    assert len(client._client.messages.calls) == 2


def test_chain_bad_summary_flags(settings: Settings, tracer: Tracer) -> None:
    client = client_with(settings, tracer, [make_response(text='{"purpose": 5}')])
    report = chaining.review("case", FILES, client)
    assert report.flags == ["schema_invalid"]


def test_chain_non_json_flags(settings: Settings, tracer: Tracer) -> None:
    client = client_with(settings, tracer, [make_response(text="not json")])
    assert chaining.review("case", FILES, client).flags == ["schema_invalid"]
