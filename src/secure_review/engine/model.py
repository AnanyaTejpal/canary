"""Data types shared by the keyless scan engine."""

from __future__ import annotations

from dataclasses import dataclass, field

SEVERITY_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}


@dataclass(frozen=True)
class Finding:
    rule_id: str  # e.g. "CNY-PY-PATH-001" or "B602"
    engine: str  # "bandit", "canary-py", "canary-js", "shield"
    title: str
    severity: str  # critical | high | medium | low | info
    confidence: str  # high | medium | low
    cwe: str  # "CWE-78"
    file: str
    line_start: int
    line_end: int
    message: str  # what was found, specific to this location
    fix: str  # how to fix it
    snippet: str = ""

    @property
    def sort_key(self) -> tuple:
        return (SEVERITY_ORDER.get(self.severity, 9), self.file, self.line_start, self.rule_id)


@dataclass
class ScanStats:
    files_scanned: int = 0
    lines_scanned: int = 0
    files_skipped: int = 0
    duration_s: float = 0.0


@dataclass
class ScanReport:
    target: str  # "paste", "upload", or "github:owner/repo@sha"
    files: dict[str, str]
    findings: list[Finding] = field(default_factory=list)
    injection_lines: dict[str, list[int]] = field(default_factory=dict)  # file -> neutralised lines
    injection_rules: dict[str, list[str]] = field(default_factory=dict)  # file -> rule names
    stats: ScanStats = field(default_factory=ScanStats)
    errors: list[str] = field(default_factory=list)  # non-fatal problems, shown to the user
    truncated: bool = False  # stopped early because of a limit

    def counts(self) -> dict[str, int]:
        out = dict.fromkeys(SEVERITY_ORDER, 0)
        for f in self.findings:
            out[f.severity] = out.get(f.severity, 0) + 1
        return out

    @property
    def injection_total(self) -> int:
        return sum(len(v) for v in self.injection_lines.values())
