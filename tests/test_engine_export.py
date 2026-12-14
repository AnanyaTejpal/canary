"""SARIF / Markdown / JSON reports for a keyless scan."""

from __future__ import annotations

import json

from secure_review.engine.export import to_json, to_markdown, to_sarif
from secure_review.engine.model import Finding, ScanReport, ScanStats


def report() -> ScanReport:
    f = Finding(
        "CNY-PY-SQL",
        "canary-py",
        "SQL built from request data",
        "high",
        "high",
        "CWE-89",
        "app.py",
        4,
        4,
        "Request data <b>",
        "Use placeholders.",
        "db.execute(q)",
    )
    return ScanReport(
        "paste", {"app.py": "x"}, [f], {"app.py": [2]}, {"app.py": ["suppression_claim"]}, ScanStats(1, 10, 0, 0.1)
    )


def test_sarif_shape() -> None:
    doc = json.loads(to_sarif(report()))
    run = doc["runs"][0]
    assert doc["version"] == "2.1.0"
    assert {r["id"] for r in run["tool"]["driver"]["rules"]} == {"CNY-PY-SQL", "CNY-INJECTION"}
    res = run["results"][0]
    assert res["level"] == "error" and res["locations"][0]["physicalLocation"]["region"]["startLine"] == 4
    assert run["tool"]["driver"]["rules"][0]["properties"]["security-severity"] == "8.0"


def test_markdown_and_json() -> None:
    md = to_markdown(report())
    assert "[HIGH] SQL built from request data" in md and "`app.py:4`" in md and "**Fix:**" in md
    data = json.loads(to_json(report()))
    assert data["counts"]["high"] == 1 and data["findings"][0]["cwe"] == "CWE-89"
