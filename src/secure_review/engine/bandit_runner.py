"""Run Bandit (Apache-2.0, PyCQA) on in-memory Python files and map its issues to ``Finding``.

Bandit reads files from disk, so the sources are written to a private temporary
directory that is deleted afterwards. Nothing is executed: Bandit only parses.
Import-only and style checks are skipped (see ``rules.BANDIT_SKIP``), and
checks that canary's own taint rules cover better are skipped too, so one bug
does not show up twice.
"""

from __future__ import annotations

import logging
import re
import tempfile
from pathlib import Path

from secure_review.engine.model import Finding
from secure_review.engine.rules import (
    BANDIT_CWE_OVERRIDE,
    BANDIT_FIX,
    BANDIT_SEVERITY,
    BANDIT_SEVERITY_OVERRIDE,
    BANDIT_SKIP,
)

# Covered by canary-py with taint information (fewer false alarms):
# B608 string-built SQL, B313-B320 XML parsers (flagged on import, not on unsafe use).
COVERED_BY_CANARY = {"B608"} | {f"B3{n}" for n in range(13, 21)}

BANDIT_VERSION: str
try:
    from bandit import __version__ as BANDIT_VERSION  # type: ignore[no-redef]
    from bandit.core import config as b_config
    from bandit.core import manager as b_manager

    AVAILABLE = True
except Exception:  # noqa: BLE001  # pragma: no cover - bandit is a pinned dependency
    BANDIT_VERSION = "missing"
    AVAILABLE = False


BANDIT_TITLES = {
    "B301": "Untrusted data unpickled",
    "B302": "Untrusted data loaded with marshal",
    "B303": "Weak hash (MD5/SHA1)",
    "B324": "Weak hash (MD5/SHA1)",
    "B307": "Use of eval",
    "B102": "Use of exec",
    "B311": "Non-cryptographic random generator",
    "B506": "Unsafe YAML load",
    "B602": "Shell command with shell=True",
    "B604": "Function call with shell=True",
    "B605": "Shell command via os.system / popen",
    "B105": "Hardcoded password string",
    "B106": "Hardcoded password argument",
    "B107": "Hardcoded password default",
    "B201": "Flask debug mode enabled",
    "B501": "TLS certificate verification disabled",
    "B113": "HTTP request without timeout",
    "B104": "Binding to all interfaces",
    "B108": "Hardcoded temp file path",
    "B202": "Archive extracted without path check",
}


_QUOTED = re.compile(r"'([^']*)'")
_PLACEHOLDER = re.compile(r"^(|changeme|change-me|example|dummy|test|password|secret|xxx+|\*+|<.*>|\{.*\})$", re.I)


def _not_a_secret(value: str) -> bool:
    """Paths, URLs, env-var names and placeholders are not leaked secrets."""
    return bool(
        _PLACEHOLDER.match(value)
        or value.startswith(("/", "./", "http://", "https://", "$"))
        or len(value) < 6
        or value.isupper()
    )


def _title(tid: str, issue: object) -> str:
    if tid in BANDIT_TITLES:
        return BANDIT_TITLES[tid]
    text = str(getattr(issue, "text", "") or getattr(issue, "test", tid))
    return text.split(".")[0][:80] or tid


def run_bandit(files: dict[str, str]) -> tuple[list[Finding], list[str]]:
    """Scan ``{relative_path: source}``; returns findings and non-fatal error messages."""
    if not AVAILABLE or not files:
        return [], ([] if AVAILABLE else ["Bandit is not installed; Python checks ran with canary rules only."])
    logging.getLogger("bandit").setLevel(logging.ERROR)
    findings: list[Finding] = []
    errors: list[str] = []
    with tempfile.TemporaryDirectory(prefix="canary-bandit-") as tmp:
        root = Path(tmp)
        for rel, src in files.items():
            dest = root / rel
            dest.parent.mkdir(parents=True, exist_ok=True)
            dest.write_text(src, encoding="utf-8")
        conf = b_config.BanditConfig()
        mgr = b_manager.BanditManager(conf, "file", quiet=True)
        mgr.discover_files([str(root)], True)
        mgr.run_tests()
        for fname, reason in getattr(mgr, "skipped", []):
            rel = Path(fname).resolve().relative_to(root.resolve()).as_posix() if fname.startswith(tmp) else fname
            if "syntax error" not in str(reason).lower():  # already reported by the parser
                errors.append(f"Bandit skipped {rel}: {reason}")
        for issue in mgr.get_issue_list():
            tid = issue.test_id
            if tid in BANDIT_SKIP or tid in COVERED_BY_CANARY:
                continue
            rel = Path(issue.fname).resolve().relative_to(root.resolve()).as_posix()
            lines = files.get(rel, "").splitlines()
            lr = [n for n in (issue.linerange or [issue.lineno]) if n]
            start, end = min(lr), max(lr)
            quoted = _QUOTED.search(issue.text or "")
            if tid in {"B105", "B106", "B107"} and quoted:
                value = quoted.group(1)
                if _not_a_secret(value):
                    continue
                # point at the line holding the literal, not the start of a long call
                for n in range(start, end + 1):
                    if 0 < n <= len(lines) and value in lines[n - 1]:
                        start = end = n
                        break
            if end - start > 6:
                end = start
            sev = BANDIT_SEVERITY_OVERRIDE.get(tid, BANDIT_SEVERITY.get(str(issue.severity), "low"))
            cwe = f"CWE-{issue.cwe.id}" if getattr(issue, "cwe", None) and issue.cwe.id else "CWE-710"
            cwe = BANDIT_CWE_OVERRIDE.get(tid, cwe)
            findings.append(
                Finding(
                    rule_id=tid,
                    engine="bandit",
                    title=_title(tid, issue),
                    severity=sev,
                    confidence=BANDIT_SEVERITY.get(str(issue.confidence), "low"),
                    cwe=cwe,
                    file=rel,
                    line_start=start,
                    line_end=end,
                    message=issue.text,
                    fix=BANDIT_FIX.get(tid, f"See the Bandit documentation for {tid}."),
                    snippet="\n".join(lines[start - 1 : end])[:400],
                )
            )
    return findings, errors
