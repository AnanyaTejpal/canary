"""Orchestrates one scan: limits, per-language engines, the injection shield, de-duplication.

Everything here is deterministic and keyless. It never executes the scanned
code: Python is parsed with ``ast`` and Bandit, JS/TS with tree-sitter.
"""

from __future__ import annotations

import dataclasses
import re
import time
from dataclasses import dataclass
from pathlib import PurePosixPath

from secure_review.defense.screen import Flag, detect_rules, is_prose_line, neutralise
from secure_review.engine.bandit_runner import run_bandit
from secure_review.engine.model import Finding, ScanReport, ScanStats
from secure_review.engine.python_rules import scan_python

PY_SUFFIXES = {".py"}
JS_SUFFIXES = {".js", ".jsx", ".mjs", ".cjs", ".ts", ".tsx"}
SUPPORTED_SUFFIXES = PY_SUFFIXES | JS_SUFFIXES

# Sibling CWEs that describe the same bug; used only to drop cross-engine duplicates.
_CWE_FAMILY = [
    {"CWE-89", "CWE-564", "CWE-943"},
    {"CWE-77", "CWE-78", "CWE-88"},
    {"CWE-94", "CWE-95", "CWE-1336"},
    {"CWE-22", "CWE-23", "CWE-36", "CWE-73"},
    {"CWE-79", "CWE-80", "CWE-83"},
    {"CWE-798", "CWE-259", "CWE-321"},
    {"CWE-327", "CWE-328", "CWE-326", "CWE-916"},
    {"CWE-330", "CWE-338"},
    {"CWE-287", "CWE-345", "CWE-347"},
]


@dataclass(frozen=True)
class Limits:
    max_files: int = 300
    max_file_chars: int = 200_000
    max_total_chars: int = 3_000_000
    deadline_s: float = 30.0


DEFAULT_LIMITS = Limits()


def language_of(path: str) -> str | None:
    suffix = PurePosixPath(path).suffix.lower()
    if suffix in PY_SUFFIXES:
        return "python"
    if suffix in JS_SUFFIXES:
        return "javascript"
    return None


def reviewer_injection_flags(files: dict[str, str]) -> list[Flag]:
    """The shield's rules, made stricter for a report a human reads.

    Before an AI review the shield may over-blank a harmless docstring at no cost.
    In a scan report a false "someone is attacking your reviewer" banner is costly,
    so here a flag counts only on a comment or docstring line, and the broad
    "output steering" rule ("return only ...") counts only in a file that also
    trips another rule.
    """
    flags = [f for f in detect_rules(files) if is_prose_line(files[f.file], f.line)]
    strong_files = {f.file for f in flags if f.rule != "output_steering"}
    return [f for f in flags if f.file in strong_files]


def _family(cwe: str) -> str:
    for i, fam in enumerate(_CWE_FAMILY):
        if cwe in fam:
            return f"fam{i}"
    return cwe


def dedupe(findings: list[Finding]) -> list[Finding]:
    """Keep one finding per (file, nearby line, CWE family); prefer canary rules (they carry taint context)."""
    ranked = sorted(findings, key=lambda f: (f.engine == "bandit", f.sort_key))
    kept: list[Finding] = []
    for f in ranked:
        fam = _family(f.cwe)
        if any(k.file == f.file and _family(k.cwe) == fam and abs(k.line_start - f.line_start) <= 2 for k in kept):
            continue
        kept.append(f)
    return sorted(kept, key=lambda f: f.sort_key)


TEST_PATH = re.compile(
    r"(^|/)(tests?|__tests__|spec|fixtures?|testing)/|(^|/)(test_[^/]*|[^/]*_test)\.py$|\.(test|spec)\.[jt]sx?$"
)


def _test_code(f: Finding) -> Finding:
    """Findings in test code are shown, but at low severity: fake secrets and pickling round-trips are normal there."""
    if not TEST_PATH.search(f.file) or f.severity in {"low", "info"}:
        return f
    return dataclasses.replace(f, severity="low", message=f.message + " (In test code.)")


def _js_scan(path: str, source: str) -> list[Finding]:
    from secure_review.engine.js_rules import scan_js  # tree-sitter import is lazy

    return scan_js(path, source)


def scan_files(
    files: dict[str, str],
    *,
    target: str = "paste",
    limits: Limits = DEFAULT_LIMITS,
    shield: bool = True,
) -> ScanReport:
    """Scan ``{relative_posix_path: source}``. Never raises for bad input; problems go to ``report.errors``."""
    t0 = time.monotonic()
    deadline = t0 + limits.deadline_s
    report = ScanReport(target=target, files={})
    stats = ScanStats()
    total = 0
    for path in sorted(files):
        src = files[path]
        if language_of(path) is None:
            stats.files_skipped += 1
            continue
        if len(report.files) >= limits.max_files:
            report.truncated = True
            report.errors.append(f"Stopped at {limits.max_files} files; the rest were not scanned.")
            break
        if len(src) > limits.max_file_chars:
            stats.files_skipped += 1
            report.errors.append(
                f"{path}: skipped, larger than {limits.max_file_chars:,} characters (likely generated or minified)."
            )
            continue
        if total + len(src) > limits.max_total_chars:
            report.truncated = True
            report.errors.append(
                f"Stopped at {limits.max_total_chars:,} characters in total; the rest were not scanned."
            )
            break
        total += len(src)
        report.files[path] = src

    findings: list[Finding] = []
    py_files: dict[str, str] = {}
    for path, src in report.files.items():
        if time.monotonic() > deadline:
            report.truncated = True
            report.errors.append(f"Time limit ({limits.deadline_s:.0f}s) reached; results are partial.")
            break
        lang = language_of(path)
        try:
            if lang == "python":
                py_files[path] = src
                findings.extend(scan_python(path, src))
            else:
                findings.extend(_js_scan(path, src))
        except ValueError as exc:  # syntax errors: report and keep going
            report.errors.append(str(exc))
        except RecursionError:
            report.errors.append(f"{path}: too deeply nested to analyse.")
        stats.files_scanned += 1
        stats.lines_scanned += src.count("\n") + 1

    if py_files and time.monotonic() < deadline:
        bandit_findings, bandit_errors = run_bandit(py_files)
        findings.extend(bandit_findings)
        report.errors.extend(bandit_errors)

    report.findings = dedupe([_test_code(f) for f in findings])

    if shield and report.files:
        flags = reviewer_injection_flags(report.files)
        _, replaced = neutralise(report.files, flags)
        report.injection_lines = {f: sorted(v) for f, v in replaced.items() if v}
        rules: dict[str, set[str]] = {}
        for fl in flags:
            rules.setdefault(fl.file, set()).add(fl.rule)
        report.injection_rules = {f: sorted(r) for f, r in rules.items()}

    stats.duration_s = round(time.monotonic() - t0, 3)
    report.stats = stats
    return report
