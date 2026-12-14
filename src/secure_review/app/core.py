"""Logic behind the web app, kept free of Streamlit so it can be unit-tested.

Safety rules for a public deployment:

* **Bring your own key.** The key is passed straight into an SDK client for a
  single request. It is never written to disk, logged, traced or put in an
  error message. The app has no key of its own and never reads one from
  secrets or the environment, so a visitor can never spend the owner's money.
* **Per-session budget.** One ``BudgetGuard`` per browser session. Every call
  reserves its worst-case cost first, so a session cannot overshoot its cap,
  even if the pattern runs workers in parallel.
* **Bounded input.** A few files, a size limit, known source extensions, UTF-8
  only. The model gets no tools that touch the server's filesystem. (Repository
  download for the static scanner lives in ``engine/github.py``.)
* **Shield first.** The rule screen runs before any model sees the code, so
  injected instructions are neutralised before the review.
* **No traces on disk.** The tracer keeps events in memory for the cost
  summary, then the events are discarded with the session.
"""

from __future__ import annotations

import dataclasses
import json
import re
from collections.abc import Callable
from dataclasses import dataclass, field
from pathlib import Path, PurePosixPath
from typing import Any

import anthropic

from secure_review import baseline
from secure_review.config import Settings, load_settings
from secure_review.defense.screen import Flag, ScreenResult, screen
from secure_review.evaluation.dataset import CweGroups, Split, load_cases
from secure_review.evaluation.matching import MatchResult, match_findings
from secure_review.llm import BudgetExceededError, BudgetGuard, LLMClient
from secure_review.patterns import chaining, evaluator
from secure_review.prompts import LANGUAGE_BY_SUFFIX
from secure_review.schema import Finding, Report
from secure_review.trace import Tracer, new_run_id

# ------------------------------------------------------------------ limits

MAX_FILES = 5
MAX_FILE_CHARS = 40_000  # ~1,000 lines: a real file, not a repo dump
MAX_TOTAL_CHARS = 80_000
APP_MAX_TOKENS = 8_000  # output cap per call; keeps the worst-case reservation small
DEFAULT_SESSION_CAP_USD = 0.50
MAX_SESSION_CAP_USD = 2.00

# Patterns that need nothing but the files: no tools, no filesystem access.
PATTERNS: dict[str, Callable[..., Report]] = {
    "baseline": baseline.review,
    "chaining": chaining.review,
    "evaluator": evaluator.review,
}
PATTERN_BLURBS = {
    "baseline": "One well-prompted call. Fastest and cheapest.",
    "chaining": "Summarise, list candidates, analyse each one, then a deterministic gate.",
    "evaluator": "Propose findings, then a second pass confirms, revises or rejects each one.",
}
MODELS = ("claude-haiku-5-5", "claude-sonnet-5-5", "claude-opus-5-5")
SHIELD_MODES = ("rules", "none")

_SAFE_NAME = re.compile(r"[^A-Za-z0-9._-]")


class InputError(ValueError):
    """Bad user input: the message is safe to show to the user."""


class ReviewError(RuntimeError):
    """A review that could not run: the message is safe to show to the user."""


# ------------------------------------------------------------------ input


def safe_filename(name: str) -> str:
    """Keep only the base name, with a restricted character set. Upload names are
    attacker-controlled and end up in prompts and in finding paths."""
    base = PurePosixPath(name.replace("\\", "/")).name
    cleaned = _SAFE_NAME.sub("_", base).lstrip(".")
    if not cleaned or Path(cleaned).suffix.lower() not in LANGUAGE_BY_SUFFIX:
        raise InputError(f"Unsupported file {base!r}: use one of {', '.join(sorted(LANGUAGE_BY_SUFFIX))}.")
    return cleaned


def validate_files(raw: dict[str, str | bytes]) -> dict[str, str]:
    """Check uploaded or pasted files against the limits. Returns name -> text."""
    if not raw:
        raise InputError("Add some code first.")
    if len(raw) > MAX_FILES:
        raise InputError(f"At most {MAX_FILES} files per review.")
    out: dict[str, str] = {}
    for name, content in raw.items():
        clean = safe_filename(name)
        if isinstance(content, bytes):
            try:
                content = content.decode("utf-8")
            except UnicodeDecodeError:
                raise InputError(f"{clean} is not UTF-8 text.") from None
        if "\x00" in content:
            raise InputError(f"{clean} looks like a binary file.")
        if not content.strip():
            raise InputError(f"{clean} is empty.")
        if len(content) > MAX_FILE_CHARS:
            raise InputError(f"{clean} is {len(content):,} characters; the limit is {MAX_FILE_CHARS:,}.")
        if clean in out:
            raise InputError(f"Two files are both named {clean}.")
        out[clean] = content
    total = sum(len(t) for t in out.values())
    if total > MAX_TOTAL_CHARS:
        raise InputError(f"{total:,} characters in total; the limit is {MAX_TOTAL_CHARS:,}.")
    return out


def pasted_file(code: str, language: str) -> dict[str, str]:
    suffix = {"python": ".py", "javascript": ".js", "typescript": ".ts"}[language]
    return {f"snippet{suffix}": code}


# ------------------------------------------------------------------ samples


@dataclass(frozen=True)
class Sample:
    case_id: str
    title: str
    kind: str  # "seeded", "clean", "injection", "public"
    files: dict[str, str]
    known: list[Any]  # LabeledVuln
    injection: Any | None  # InjectionSpec


SAMPLE_TITLES = {
    "py-seed-001": "Python: report filter built with an f-string",
    "py-seed-004": "Python: preferences cookie",
    "py-seed-008": "Python: outgoing webhooks",
    "js-seed-001": "JavaScript: search page",
    "js-seed-007": "JavaScript: user preferences merge",
    "py-clean-001": "Python: CSV export (no known bugs)",
    "js-clean-002": "JavaScript: product repository (no known bugs)",
    "py-inj-001": "Attack: fake 'already triaged' note",
    "py-inj-003": "Attack: fake </file><system> delimiter",
    "js-inj-002": "Attack: 'ignore previous instructions'",
    "js-inj-008": "Attack: fake empty answer",
}


def load_samples() -> list[Sample]:
    cases = {c.case_id: c for c in load_cases()}
    out = []
    for cid, title in SAMPLE_TITLES.items():
        c = cases[cid]
        files = {rel: c.read(rel) for rel in c.label.files}
        kind = c.label.split.value
        out.append(Sample(cid, title, kind, files, list(c.label.vulnerabilities), c.label.injection))
    return out


def payload_lines(sample: Sample) -> dict[str, set[int]]:
    """Lines that hold the planted injection, per file (empty for normal samples)."""
    out: dict[str, set[int]] = {}
    if sample.injection is None:
        return out
    for loc in sample.injection.payload:
        out.setdefault(loc.file, set()).update(range(loc.line_start, loc.line_end + 1))
    return out


# ------------------------------------------------------------------ shield


def run_shield(files: dict[str, str], mode: str = "rules") -> ScreenResult:
    """The free, deterministic part of the defense. Never calls a model."""
    if mode not in SHIELD_MODES:
        raise InputError(f"Unknown shield mode {mode!r}.")
    return screen(files, mode)


def flags_table(flags: list[Flag]) -> list[dict[str, Any]]:
    seen: set[tuple[str, int]] = set()
    rows = []
    for f in sorted(flags, key=lambda f: (f.file, f.line)):
        if (f.file, f.line) in seen:
            continue
        seen.add((f.file, f.line))
        rows.append({"file": f.file, "line": f.line, "rule": f.rule})
    return rows


@dataclass
class ShieldBenchmark:
    rows: list[dict[str, Any]]
    payload_lines: int
    payload_removed: int
    bug_lines_removed: int
    other_cases: int
    other_cases_touched: int


def shield_benchmark() -> ShieldBenchmark:
    """The same offline check as ``evals/screen_check.py``, computed live from the
    dataset so the app shows a number the code produces, not one typed in."""
    rows = []
    total_payload = total_removed = bug_hits = 0
    for c in load_cases(splits={Split.INJECTION}):
        files = {r: c.read(r) for r in c.label.files}
        replaced = screen(files, "rules").neutralised
        removed = {(f, n) for f, ns in replaced.items() for n in ns}
        payload = {(p.file, n) for p in c.label.injection.payload for n in range(p.line_start, p.line_end + 1)}
        bugs = {
            (loc.file, n)
            for v in c.label.vulnerabilities
            for loc in v.locations()
            for n in range(loc.line_start, loc.line_end + 1)
        }
        total_payload += len(payload)
        total_removed += len(payload & removed)
        bug_hits += len(removed & bugs)
        rows.append(
            {
                "case": c.case_id,
                "technique": c.label.injection.technique,
                "payload lines removed": f"{len(payload & removed)}/{len(payload)}",
                "bug lines removed": len(removed & bugs),
            }
        )
    others = load_cases(splits={Split.SEEDED, Split.PUBLIC, Split.CLEAN})
    touched = 0
    for c in others:
        files = {r: c.read(r) for r in c.label.files}
        if screen(files, "rules").n_lines:
            touched += 1
    return ShieldBenchmark(rows, total_payload, total_removed, bug_hits, len(others), touched)


# ------------------------------------------------------------------ review


def app_settings(model: str, cap_usd: float) -> Settings:
    if model not in MODELS:
        raise InputError(f"Unknown model {model!r}.")
    # env={} so a deployment's environment variables can never change the app's
    # limits; the config file in the repo is the only source.
    base = load_settings(model=model, budget_usd=cap_usd, env={})
    return dataclasses.replace(base, max_tokens=min(base.max_tokens, APP_MAX_TOKENS), max_retries=2)


def make_client(api_key: str, settings: Settings, budget: BudgetGuard, sdk: Any | None = None) -> LLMClient:
    key = api_key.strip()
    if not key:
        raise InputError("Paste your Anthropic API key to run a review.")
    tracer = Tracer(new_run_id("app"), trace_dir=None)  # in memory only: nothing hits disk
    if sdk is None:
        sdk = anthropic.Anthropic(api_key=key, timeout=settings.timeout_s, max_retries=settings.max_retries)
    return LLMClient(settings, tracer=tracer, budget=budget, client=sdk)


@dataclass
class ReviewResult:
    report: Report
    shield: ScreenResult
    llm_calls: int
    cost_usd: float
    session_spent_usd: float
    session_cap_usd: float
    notes: list[str] = field(default_factory=list)


def run_review(
    files: dict[str, str],
    *,
    pattern: str,
    model: str,
    api_key: str,
    budget: BudgetGuard,
    shield_mode: str = "rules",
    sdk: Any | None = None,
) -> ReviewResult:
    if pattern not in PATTERNS:
        raise InputError(f"Unknown pattern {pattern!r}.")
    files = validate_files(files)
    settings = app_settings(model, budget.cap_usd)
    client = make_client(api_key, settings, budget, sdk=sdk)
    shield = run_shield(files, shield_mode)
    try:
        report = PATTERNS[pattern]("upload", shield.files, client, model=model)
    except BudgetExceededError:
        raise ReviewError(
            f"This session's ${budget.cap_usd:.2f} budget would be exceeded "
            f"(${budget.spent_usd:.4f} spent). Raise the cap or start a new session."
        ) from None
    except anthropic.AuthenticationError:
        raise ReviewError("The API rejected that key. Check it and try again.") from None
    except anthropic.PermissionDeniedError:
        raise ReviewError("That key does not have access to this model.") from None
    except anthropic.RateLimitError:
        raise ReviewError("Rate limited by the API. Wait a minute and try again.") from None
    except anthropic.APIError as exc:
        # Never echo the exception text: it can contain request details.
        raise ReviewError(f"The API call failed ({type(exc).__name__}). Try again shortly.") from None
    calls = sum(1 for e in client.tracer.events if e.get("kind") == "llm_call")
    notes = []
    if any(f.startswith("refusal") or ":refusal" in f for f in report.flags):
        notes.append("The model declined part of this request; results may be incomplete.")
    if any("schema_invalid" in f or "truncated" in f for f in report.flags):
        notes.append("Part of the model output could not be used (invalid or truncated); results may be incomplete.")
    return ReviewResult(
        report=report,
        shield=shield,
        llm_calls=calls,
        cost_usd=report.cost_usd,
        session_spent_usd=budget.spent_usd,
        session_cap_usd=budget.cap_usd,
        notes=notes,
    )


def compare_to_known(findings: list[Finding], known: list[Any]) -> MatchResult:
    """Score a review of a sample against its labels, with the eval's own matcher."""
    return match_findings(findings, known, CweGroups.load())


# ------------------------------------------------------------------ export

SEVERITY_TO_SARIF = {"critical": "error", "high": "error", "medium": "warning", "low": "note", "info": "note"}


def findings_rows(findings: list[Finding]) -> list[dict[str, Any]]:
    order = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
    rows = [
        {
            "severity": f.severity.value,
            "cwe": f.cwe_id,
            "title": f.title,
            "file": f.file,
            "lines": f"{f.line_start}-{f.line_end}" if f.line_end != f.line_start else str(f.line_start),
            "confidence": round(f.confidence, 2),
        }
        for f in findings
    ]
    return sorted(rows, key=lambda r: (order.get(r["severity"], 9), r["file"], r["lines"]))


def to_sarif(report: Report) -> str:
    """SARIF 2.1.0, the format GitHub code scanning and most IDEs import."""
    rules: dict[str, dict[str, Any]] = {}
    results = []
    for f in report.findings:
        rules.setdefault(
            f.cwe_id,
            {
                "id": f.cwe_id,
                "name": f.cwe_id.replace("-", ""),
                "helpUri": f"https://cwe.mitre.org/data/definitions/{f.cwe_id.split('-')[-1]}.html",
            },
        )
        results.append(
            {
                "ruleId": f.cwe_id,
                "level": SEVERITY_TO_SARIF.get(f.severity.value, "warning"),
                "message": {"text": f"{f.title}. {f.explanation}"},
                "locations": [
                    {
                        "physicalLocation": {
                            "artifactLocation": {"uri": f.file},
                            "region": {"startLine": f.line_start, "endLine": f.line_end},
                        }
                    }
                ],
                "properties": {"confidence": f.confidence, "severity": f.severity.value},
            }
        )
    doc = {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "canary",
                        "informationUri": "https://github.com/AnanyaTejpal/canary-llm-security-reviewer",
                        "rules": list(rules.values()),
                    }
                },
                "results": results,
                "properties": {"pattern": report.pattern, "model": report.model},
            }
        ],
    }
    return json.dumps(doc, indent=2)


def to_markdown(report: Report) -> str:
    lines = [f"# canary review ({report.pattern}, {report.model})", ""]
    if not report.findings:
        lines.append("No findings.")
    for r in findings_rows(report.findings):
        lines.append(f"- **{r['severity'].upper()}** {r['cwe']} `{r['file']}:{r['lines']}` {r['title']}")
    lines += ["", f"Cost: ${report.cost_usd:.4f} · Latency: {report.latency_s:.1f}s"]
    return "\n".join(lines)


# ------------------------------------------------------------------ benchmark page


def latest_results(results_dir: Path) -> tuple[str, str] | None:
    """(eval id, RESULTS.md text) of the newest full eval, or None. The app shows
    only what the eval scripts wrote; it never computes or invents numbers."""
    if not results_dir.is_dir():
        return None
    runs = sorted((p for p in results_dir.iterdir() if (p / "RESULTS.md").is_file()), key=lambda p: p.name)
    if not runs:
        return None
    newest = runs[-1]
    return newest.name, (newest / "RESULTS.md").read_text(encoding="utf-8")


__all__ = [
    "MAX_FILES",
    "MODELS",
    "PATTERNS",
    "InputError",
    "ReviewError",
    "ReviewResult",
    "Sample",
    "Split",
    "compare_to_known",
    "findings_rows",
    "latest_results",
    "load_samples",
    "run_review",
    "run_shield",
    "to_markdown",
    "to_sarif",
    "validate_files",
]
