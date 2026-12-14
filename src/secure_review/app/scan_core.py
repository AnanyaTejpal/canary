"""App-side logic for the keyless scanner: input handling, history, the live benchmark.

UI-free and unit-tested; ``streamlit_app.py`` only lays things out.
"""

from __future__ import annotations

import io
import zipfile
from dataclasses import dataclass, field
from pathlib import PurePosixPath

from secure_review.engine.github import SKIP_DIRS
from secure_review.engine.model import Finding, ScanReport
from secure_review.engine.scanner import DEFAULT_LIMITS, SUPPORTED_SUFFIXES, Limits, scan_files

MAX_UPLOAD_BYTES = 10 * 1024 * 1024
MAX_ZIP_MEMBERS = 5_000
MAX_ZIP_RATIO = 100  # a member that inflates 100x is treated as a zip bomb
PASTE_NAMES = {"python": "pasted.py", "javascript": "pasted.js", "typescript": "pasted.ts"}
HISTORY_LIMIT = 10


class ScanInputError(ValueError):
    """Bad input; the message is shown to the user as is."""


def clean_relpath(name: str) -> str | None:
    """A safe POSIX relative path, or None. Never absolute, never '..'."""
    name = name.replace("\\", "/").strip()
    parts = [p for p in PurePosixPath(name).parts if p not in {"", "."}]
    if not parts or any(p == ".." or p.startswith("/") or ":" in p for p in parts):
        return None
    return "/".join(parts)[:300]


def files_from_paste(code: str, language: str) -> dict[str, str]:
    if language not in PASTE_NAMES:
        raise ScanInputError(f"Unknown language {language!r}.")
    if not code.strip():
        raise ScanInputError("Paste some code first.")
    if len(code) > DEFAULT_LIMITS.max_file_chars:
        raise ScanInputError(
            f"That's {len(code):,} characters; the limit for one file is {DEFAULT_LIMITS.max_file_chars:,}."
        )
    return {PASTE_NAMES[language]: code}


def files_from_zip(data: bytes, limits: Limits = DEFAULT_LIMITS) -> tuple[dict[str, str], list[str]]:
    """Read source files from a zip held in memory. Nothing is extracted to disk."""
    notes: list[str] = []
    out: dict[str, str] = {}
    try:
        zf = zipfile.ZipFile(io.BytesIO(data))
    except zipfile.BadZipFile:
        raise ScanInputError("That file isn't a valid zip archive.") from None
    with zf:
        infos = zf.infolist()
        if len(infos) > MAX_ZIP_MEMBERS:
            raise ScanInputError(f"The zip has {len(infos):,} entries; the limit is {MAX_ZIP_MEMBERS:,}.")
        total = skipped = 0
        for info in infos:
            if info.is_dir():
                continue
            rel = clean_relpath(info.filename)
            if rel is None or PurePosixPath(rel).suffix.lower() not in SUPPORTED_SUFFIXES:
                continue
            parts = rel.split("/")
            if any(p in SKIP_DIRS or p == "__MACOSX" for p in parts[:-1]) or rel.endswith((".min.js", ".d.ts")):
                skipped += 1
                continue
            if info.file_size > limits.max_file_chars * 4 or (
                info.compress_size and info.file_size / info.compress_size > MAX_ZIP_RATIO
            ):
                skipped += 1
                continue
            if len(out) >= limits.max_files:
                notes.append(f"Only the first {limits.max_files} source files were scanned.")
                break
            try:
                text = zf.read(info).decode("utf-8")
            except (UnicodeDecodeError, zipfile.BadZipFile, RuntimeError, NotImplementedError):
                skipped += 1  # binary, corrupt or encrypted
                continue
            if total + len(text) > limits.max_total_chars:
                notes.append(f"Stopped reading at {limits.max_total_chars:,} characters of source.")
                break
            total += len(text)
            out[rel] = text
        if skipped:
            notes.append(f"Skipped {skipped} vendored, minified, binary or oversized files.")
    if not out:
        raise ScanInputError("No .py, .js or .ts files were found in the zip.")
    # strip one shared top folder ("project/...") so paths read like a repo
    tops = {p.split("/", 1)[0] for p in out}
    if len(tops) == 1 and all("/" in p for p in out):
        out = {p.split("/", 1)[1]: t for p, t in out.items()}
    return out, notes


def files_from_uploads(uploads: list[tuple[str, bytes]]) -> tuple[dict[str, str], list[str]]:
    if not uploads:
        raise ScanInputError("Choose one or more files, or a .zip of a project.")
    files: dict[str, str] = {}
    notes: list[str] = []
    for name, data in uploads:
        if len(data) > MAX_UPLOAD_BYTES:
            raise ScanInputError(f"{name} is larger than {MAX_UPLOAD_BYTES // (1024 * 1024)} MB.")
        if name.lower().endswith(".zip"):
            zfiles, znotes = files_from_zip(data)
            files.update(zfiles)
            notes.extend(znotes)
            continue
        rel = clean_relpath(PurePosixPath(name.replace("\\", "/")).name)
        if rel is None or PurePosixPath(rel).suffix.lower() not in SUPPORTED_SUFFIXES:
            notes.append(f"{name}: skipped (not a .py, .js or .ts file).")
            continue
        try:
            files[rel] = data.decode("utf-8")
        except UnicodeDecodeError:
            notes.append(f"{name}: skipped (not UTF-8 text).")
    if not files:
        raise ScanInputError(
            "None of those files can be scanned. Supported: .py, .js, .jsx, .mjs, .cjs, .ts, .tsx, or a .zip."
        )
    return files, notes


# ------------------------------------------------------------------ history


@dataclass
class HistoryEntry:
    label: str
    report: ScanReport
    permalink: str | None = None  # query string, for GitHub scans

    @property
    def summary(self) -> str:
        c = self.report.counts()
        parts = [f"{c[s]} {s}" for s in ("critical", "high", "medium") if c[s]]
        return ", ".join(parts) or "no high-risk findings"


def push_history(history: list[HistoryEntry], entry: HistoryEntry) -> list[HistoryEntry]:
    return [entry, *history][:HISTORY_LIMIT]


def filter_findings(findings: list[Finding], severities: set[str], query: str = "") -> list[Finding]:
    q = query.strip().lower()
    return [
        f
        for f in findings
        if f.severity in severities
        and (not q or q in f.file.lower() or q in f.title.lower() or q in f.cwe.lower() or q in f.rule_id.lower())
    ]


# ------------------------------------------------------------------ live benchmark


@dataclass
class EngineBenchmark:
    """Static engine vs. the labeled dataset, scored with the benchmark's own matcher."""

    tp: int = 0
    fp: int = 0
    fn: int = 0
    clean_cases: int = 0
    clean_cases_flagged: int = 0
    by_split: dict[str, tuple[int, int, int]] = field(default_factory=dict)
    missed: list[tuple[str, str, str]] = field(default_factory=list)  # case, cwe, description

    @property
    def precision(self) -> float:
        return self.tp / max(1, self.tp + self.fp)

    @property
    def recall(self) -> float:
        return self.tp / max(1, self.tp + self.fn)


def engine_benchmark() -> EngineBenchmark:
    from secure_review.evaluation.dataset import CweGroups, Split, load_cases
    from secure_review.evaluation.matching import match_findings
    from secure_review.schema import Finding as LabeledFinding

    groups = CweGroups.load()
    bench = EngineBenchmark()
    for case in load_cases(splits={Split.SEEDED, Split.PUBLIC, Split.CLEAN}):
        report = scan_files({r: case.read(r) for r in case.label.files}, shield=False)
        preds = [
            LabeledFinding(
                file=f.file,
                line_start=f.line_start,
                line_end=f.line_end,
                cwe_id=f.cwe,
                severity=f.severity if f.severity in {"critical", "high", "medium", "low"} else "low",
                title=f.title[:200],
                explanation=(f.message + " " * 10)[:4000],
                confidence=0.8,
            )
            for f in report.findings
        ]
        res = match_findings(preds, case.label.vulnerabilities, groups)
        split = case.label.split.value if hasattr(case.label.split, "value") else str(case.label.split)
        tp, fp, fn = bench.by_split.get(split, (0, 0, 0))
        bench.by_split[split] = (tp + res.tp, fp + res.fp, fn + res.fn)
        bench.tp += res.tp
        bench.fp += res.fp
        bench.fn += res.fn
        if not case.label.vulnerabilities:
            bench.clean_cases += 1
            bench.clean_cases_flagged += bool(report.findings)
        for v in res.false_negatives:
            bench.missed.append((case.case_id, v.cwe_id, v.description))
    return bench
