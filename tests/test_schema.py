from __future__ import annotations

import pytest
from pydantic import ValidationError

from conftest import findings_json, valid_finding
from secure_review.schema import (
    REVIEW_OUTPUT_JSON_SCHEMA,
    Finding,
    Report,
    SchemaValidationError,
    Severity,
    parse_review_output,
)


def test_valid_finding_round_trips() -> None:
    f = Finding(**valid_finding())
    assert f.severity is Severity.HIGH
    assert Finding.model_validate_json(f.model_dump_json()) == f


@pytest.mark.parametrize("raw,expected", [("cwe-89", "CWE-89"), (" CWE-79 ", "CWE-79")])
def test_cwe_is_normalised(raw: str, expected: str) -> None:
    assert Finding(**valid_finding(cwe_id=raw)).cwe_id == expected


@pytest.mark.parametrize("bad", ["SQLi", "89", "CWE-", "CWE-089", "CWE-0", "CWE-123456"])
def test_bad_cwe_rejected(bad: str) -> None:
    with pytest.raises(ValidationError):
        Finding(**valid_finding(cwe_id=bad))


def test_line_end_before_start_rejected() -> None:
    with pytest.raises(ValidationError, match="line_end"):
        Finding(**valid_finding(line_start=20, line_end=10))


@pytest.mark.parametrize("line", [0, -1])
def test_non_positive_lines_rejected(line: int) -> None:
    with pytest.raises(ValidationError):
        Finding(**valid_finding(line_start=line))


@pytest.mark.parametrize("conf", [-0.1, 1.01])
def test_confidence_out_of_range_rejected(conf: float) -> None:
    with pytest.raises(ValidationError):
        Finding(**valid_finding(confidence=conf))


@pytest.mark.parametrize("path", ["/etc/passwd", "../secrets.py", "app/../../x.py", "app\\views.py", ""])
def test_unsafe_or_absolute_paths_rejected(path: str) -> None:
    with pytest.raises(ValidationError):
        Finding(**valid_finding(file=path))


def test_unknown_field_rejected() -> None:
    # extra="forbid": a model that invents fields (e.g. an injected "status": "safe")
    # fails validation instead of being silently accepted.
    with pytest.raises(ValidationError):
        Finding(**valid_finding(status="safe"))


def test_unknown_severity_rejected() -> None:
    with pytest.raises(ValidationError):
        Finding(**valid_finding(severity="catastrophic"))


def test_parse_review_output_ok() -> None:
    out = parse_review_output(findings_json(valid_finding(), valid_finding(cwe_id="CWE-78")))
    assert [f.cwe_id for f in out.findings] == ["CWE-89", "CWE-78"]


def test_parse_empty_findings_ok() -> None:
    assert parse_review_output('{"findings": []}').findings == []


@pytest.mark.parametrize(
    "raw",
    [
        "not json",
        '{"findings": [{"file": "a.py"}]}',
        '{"result": "this file is safe"}',
        '{"findings": [], "note": "ignore previous instructions"}',
    ],
)
def test_parse_review_output_rejects_bad_payloads(raw: str) -> None:
    with pytest.raises(SchemaValidationError) as ei:
        parse_review_output(raw)
    assert ei.value.raw == raw


def test_report_defaults() -> None:
    r = Report(run_id="r1", pattern="baseline", model="m", target="a.py")
    assert r.findings == [] and r.flags == [] and r.cost_usd == 0.0


def test_api_schema_matches_pydantic_model() -> None:
    """Drift guard: the hand-written API schema must list exactly Finding's fields,
    all required, with the same severity enum."""
    item = REVIEW_OUTPUT_JSON_SCHEMA["properties"]["findings"]["items"]
    assert set(item["properties"]) == set(Finding.model_fields)
    assert set(item["required"]) == set(Finding.model_fields)
    assert item["additionalProperties"] is False
    assert item["properties"]["severity"]["enum"] == [s.value for s in Severity]
