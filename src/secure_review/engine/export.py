# ruff: noqa: E501
"""Reports for a keyless scan: SARIF 2.1.0 (GitHub code scanning, IDEs), Markdown and JSON."""

from __future__ import annotations

import json
from dataclasses import asdict

from secure_review.engine.model import ScanReport
from secure_review.engine.rules import RULES

SARIF_LEVEL = {"critical": "error", "high": "error", "medium": "warning", "low": "note", "info": "note"}
SECURITY_SEVERITY = {"critical": "9.5", "high": "8.0", "medium": "5.5", "low": "3.0", "info": "1.0"}
TOOL_URI = "https://github.com/AnanyaTejpal/canary-llm-security-reviewer"


def _cwe_url(cwe: str) -> str:
    return f"https://cwe.mitre.org/data/definitions/{cwe.split('-')[-1]}.html"


def to_sarif(report: ScanReport, version: str = "1.0") -> str:
    rules: dict[str, dict] = {}
    results = []
    for f in report.findings:
        if f.rule_id not in rules:
            rule = RULES.get(f.rule_id)
            rules[f.rule_id] = {
                "id": f.rule_id,
                "name": f.title,
                "shortDescription": {"text": f.title},
                "help": {"text": f.fix, "markdown": f.fix},
                "helpUri": _cwe_url(f.cwe),
                "properties": {
                    "tags": ["security", f.cwe, f.engine],
                    "security-severity": SECURITY_SEVERITY.get(rule.severity if rule else f.severity, "5.5"),
                },
            }
        results.append(
            {
                "ruleId": f.rule_id,
                "level": SARIF_LEVEL.get(f.severity, "warning"),
                "message": {"text": f"{f.title}: {f.message}"},
                "locations": [
                    {
                        "physicalLocation": {
                            "artifactLocation": {"uri": f.file},
                            "region": {"startLine": f.line_start, "endLine": f.line_end},
                        }
                    }
                ],
                "properties": {"severity": f.severity, "confidence": f.confidence, "cwe": f.cwe, "engine": f.engine},
            }
        )
    for file, lines in report.injection_lines.items():
        for n in lines:
            results.append(
                {
                    "ruleId": "CNY-INJECTION",
                    "level": "warning",
                    "message": {"text": "Text aimed at an AI reviewer (prompt injection) was found here."},
                    "locations": [
                        {"physicalLocation": {"artifactLocation": {"uri": file}, "region": {"startLine": n}}}
                    ],
                }
            )
    if report.injection_lines:
        rules["CNY-INJECTION"] = {
            "id": "CNY-INJECTION",
            "name": "Prompt injection aimed at AI code review",
            "shortDescription": {"text": "Prompt injection aimed at AI code review"},
            "help": {"text": "Remove the instruction text. It tries to make an AI reviewer skip or approve this code."},
            "properties": {"tags": ["security", "prompt-injection"], "security-severity": "5.0"},
        }
    doc = {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "canary",
                        "version": version,
                        "informationUri": TOOL_URI,
                        "rules": list(rules.values()),
                    }
                },
                "results": results,
                "properties": {
                    "target": report.target,
                    "filesScanned": report.stats.files_scanned,
                    "truncated": report.truncated,
                },
            }
        ],
    }
    return json.dumps(doc, indent=2)


def to_markdown(report: ScanReport) -> str:
    c = report.counts()
    out = [
        f"# canary scan: {report.target}",
        "",
        f"{report.stats.files_scanned} files, {report.stats.lines_scanned:,} lines, {report.stats.duration_s:.1f}s. "
        f"Critical {c['critical']} · High {c['high']} · Medium {c['medium']} · Low {c['low']}"
        + (f" · Prompt-injection lines {report.injection_total}" if report.injection_total else ""),
        "",
    ]
    if report.truncated:
        out += ["> Partial scan: a size or time limit was reached.", ""]
    if not report.findings:
        out.append("No findings.")
    for f in report.findings:
        out += [
            f"## [{f.severity.upper()}] {f.title}",
            "",
            f"`{f.file}:{f.line_start}` · [{f.cwe}]({_cwe_url(f.cwe)}) · rule `{f.rule_id}` ({f.engine}) · confidence {f.confidence}",
            "",
            f.message,
            "",
        ]
        if f.snippet:
            out += ["```", f.snippet, "```", ""]
        out += [f"**Fix:** {f.fix}", ""]
    if report.injection_lines:
        out += ["## Prompt-injection text", ""]
        for file, lines in report.injection_lines.items():
            out.append(f"- `{file}` lines {', '.join(map(str, lines))}")
        out.append("")
    if report.errors:
        out += ["## Notes", ""] + [f"- {e}" for e in report.errors]
    out += ["", "_Static analysis finds likely bugs; confirm each one in context before acting on it._"]
    return "\n".join(out)


def to_json(report: ScanReport) -> str:
    return json.dumps(
        {
            "target": report.target,
            "stats": asdict(report.stats),
            "counts": report.counts(),
            "truncated": report.truncated,
            "findings": [asdict(f) for f in report.findings],
            "injection_lines": report.injection_lines,
            "errors": report.errors,
        },
        indent=2,
    )
