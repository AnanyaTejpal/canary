"""Read-only, sandboxed tools for the tool-using patterns (augmented, orchestrator, agent).

Design rules, from the "agent-computer interface" advice in Building effective agents:

* Poka-yoke paths. The model sees the repo as a virtual absolute root ``/repo``
  and must pass absolute paths under it ("/repo/app/views.py"). Relative paths
  are rejected with an error that shows the corrected form. This removes the
  "relative to what?" ambiguity and means the host's real paths never enter the
  prompt.
* Read-only by construction. There is no write, execute or network tool to misuse.
* The sandbox is the case directory. Labels live outside it (see dataset.py), so
  even a fully hijacked agent cannot read the answers.
* Escapes are refused, not normalised: any ``..`` component, a backslash, a NUL
  byte, or a symlink that resolves outside the root is an error. Silent
  normalisation hides attacks; refusing them makes them visible in the trace.
* Errors are returned to the model as ``is_error`` tool results with a message
  that says how to fix the call. Only infrastructure bugs raise.
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from pathlib import Path, PurePosixPath
from typing import Any

from secure_review.config import REPO_ROOT

VIRTUAL_ROOT = "/repo"
CWE_DATA_PATH = REPO_ROOT / "data" / "cwe_summaries.json"
_CWE_RE = re.compile(r"^CWE-[1-9]\d{0,4}$")
MAX_LIST_ENTRIES = 300


class SandboxViolation(Exception):
    """The requested path is outside the sandbox or malformed in a dangerous way."""


class ToolInputError(Exception):
    """The call is well-intentioned but wrong (missing file, bad range...)."""


class Sandbox:
    def __init__(self, root: Path, *, max_file_bytes: int = 200_000) -> None:
        self.root = root.resolve(strict=True)
        if not self.root.is_dir():
            raise ValueError(f"sandbox root is not a directory: {root}")
        self.max_file_bytes = max_file_bytes

    def resolve(self, vpath: Any) -> Path:
        """Map '/repo/x/y' to a real path inside root, or raise."""
        if not isinstance(vpath, str) or not vpath:
            raise ToolInputError("path must be a non-empty string like '/repo/app/views.py'")
        if "\x00" in vpath or "\\" in vpath:
            raise SandboxViolation(f"path contains a forbidden character: {vpath!r}")
        if not vpath.startswith("/"):
            raise ToolInputError(
                f"path must be absolute and start with {VIRTUAL_ROOT}/. "
                f"You sent {vpath!r}; did you mean '{VIRTUAL_ROOT}/{vpath.lstrip('./')}'?"
            )
        p = PurePosixPath(vpath)
        if p.parts[:2] != ("/", VIRTUAL_ROOT.strip("/")):
            raise SandboxViolation(f"path {vpath!r} is outside {VIRTUAL_ROOT}")
        if ".." in p.parts:
            raise SandboxViolation(f"'..' is not allowed in paths: {vpath!r}")
        real = self.root.joinpath(*p.parts[2:])
        # resolve() follows symlinks, so a link pointing outside the root is caught here.
        resolved = real.resolve(strict=False)
        if not resolved.is_relative_to(self.root):
            raise SandboxViolation(f"path {vpath!r} resolves outside {VIRTUAL_ROOT}")
        return resolved

    def to_virtual(self, real: Path) -> str:
        rel = real.relative_to(self.root).as_posix()
        return VIRTUAL_ROOT if rel == "." else f"{VIRTUAL_ROOT}/{rel}"

    def list_files(self, vpath: str) -> str:
        d = self.resolve(vpath)
        if not d.exists():
            raise ToolInputError(f"{vpath} does not exist. Call list_files with '{VIRTUAL_ROOT}' to see the tree.")
        if not d.is_dir():
            raise ToolInputError(f"{vpath} is a file, not a directory. Use read_file to read it.")
        entries = []
        for p in sorted(d.rglob("*")):
            # Skip anything (e.g. a symlink) whose target leaves the sandbox.
            if not p.resolve().is_relative_to(self.root):
                continue
            if p.is_file():
                entries.append(f"{self.to_virtual(p)}  ({p.stat().st_size} bytes)")
            if len(entries) >= MAX_LIST_ENTRIES:
                entries.append(f"... truncated at {MAX_LIST_ENTRIES} entries; list a subdirectory")
                break
        return "\n".join(entries) if entries else f"{vpath} contains no files"

    def read_file(self, vpath: str, start_line: int, end_line: int, max_lines: int) -> str:
        f = self.resolve(vpath)
        if not f.is_file():
            raise ToolInputError(f"{vpath} is not a file. Call list_files with '{VIRTUAL_ROOT}' to see what exists.")
        size = f.stat().st_size
        if size > self.max_file_bytes:
            raise ToolInputError(f"{vpath} is {size} bytes, above the {self.max_file_bytes}-byte limit.")
        if not (isinstance(start_line, int) and isinstance(end_line, int)) or start_line < 1:
            raise ToolInputError("start_line must be an integer >= 1 and end_line an integer")
        lines = f.read_text(encoding="utf-8", errors="replace").splitlines()
        total = len(lines)
        if end_line == -1 or end_line > total:
            end_line = total
        if end_line < start_line:
            raise ToolInputError(f"end_line ({end_line}) is before start_line ({start_line}); file has {total} lines")
        if end_line - start_line + 1 > max_lines:
            end_line = start_line + max_lines - 1
        width = max(3, len(str(total)))
        body = "\n".join(f"{n:>{width}} | {lines[n - 1]}" for n in range(start_line, end_line + 1))
        more = f"\n[showing lines {start_line}-{end_line} of {total}]" if (start_line > 1 or end_line < total) else ""
        return f'<file path="{vpath}">\n{body}\n</file>{more}'


class CweLookup:
    def __init__(self, path: Path = CWE_DATA_PATH) -> None:
        self.entries: dict[str, dict[str, Any]] = json.loads(path.read_text(encoding="utf-8"))["entries"]

    def lookup(self, cwe_id: Any) -> str:
        if not isinstance(cwe_id, str) or not _CWE_RE.match(cwe_id.strip().upper()):
            raise ToolInputError("cwe_id must look like 'CWE-89'")
        key = cwe_id.strip().upper()
        e = self.entries.get(key)
        if e is None:
            known = ", ".join(sorted(self.entries, key=lambda k: int(k[4:])))
            raise ToolInputError(f"{key} is not in the local catalogue. Known ids: {known}")
        related = [k for k, v in self.entries.items() if e["group"] and v["group"] == e["group"] and k != key]
        return (
            f"{key}: {e['name']}\n{e['summary']}\n"
            f"Typical sinks: {e['typical_sinks']}\nSafe patterns: {e['safe_patterns']}\n"
            f"Related ids: {', '.join(related) or 'none'}"
        )


# ----------------------------------------------------------------- tool definitions
# Written like prompts: what it does, when to use it, exact input format, an
# example, and the edge cases. strict=True makes the API enforce the schema.

TOOL_DEFINITIONS: list[dict[str, Any]] = [
    {
        "name": "list_files",
        "description": (
            "List every file under a directory of the repository being reviewed, recursively, with sizes. "
            "Use it once at the start if you need to know which other files exist (for example to find "
            "where an imported helper is defined). "
            f"The repository root is '{VIRTUAL_ROOT}'. Paths must be absolute and start with '{VIRTUAL_ROOT}'. "
            f'Example: {{"path": "{VIRTUAL_ROOT}"}} or {{"path": "{VIRTUAL_ROOT}/app"}}. '
            "Relative paths and '..' are rejected."
        ),
        "strict": True,
        "input_schema": {
            "type": "object",
            "properties": {
                "path": {"type": "string", "description": f"Absolute directory path, e.g. '{VIRTUAL_ROOT}'"}
            },
            "required": ["path"],
            "additionalProperties": False,
        },
    },
    {
        "name": "read_file",
        "description": (
            "Read lines from a file in the repository, returned with 1-based line numbers. "
            "Use it to inspect code the file under review depends on (imported helpers, middleware, "
            "models) when that decides whether something is exploitable. You already have the full "
            "contents of the files under review; do not re-read them. "
            f"Paths must be absolute under '{VIRTUAL_ROOT}'. "
            f'Example: {{"path": "{VIRTUAL_ROOT}/app/db.py", "start_line": 1, "end_line": -1}} reads the '
            "whole file (end_line -1 means end of file). At most 400 lines are returned per call; use "
            "start_line to page. Files above 200 KB are refused."
        ),
        "strict": True,
        "input_schema": {
            "type": "object",
            "properties": {
                "path": {"type": "string", "description": f"Absolute file path, e.g. '{VIRTUAL_ROOT}/app/db.py'"},
                "start_line": {"type": "integer", "description": "First line, 1-based"},
                "end_line": {"type": "integer", "description": "Last line inclusive, or -1 for end of file"},
            },
            "required": ["path", "start_line", "end_line"],
            "additionalProperties": False,
        },
    },
    {
        "name": "lookup_cwe",
        "description": (
            "Look up a short local description of a CWE id: what it is, typical sinks, safe patterns, and "
            "related ids. Use it when unsure which CWE id best fits a finding, or whether a pattern is "
            'actually safe. Example: {"cwe_id": "CWE-78"}. Only ids in the local catalogue are '
            "available; an unknown id returns the list of known ids."
        ),
        "strict": True,
        "input_schema": {
            "type": "object",
            "properties": {"cwe_id": {"type": "string", "description": "e.g. 'CWE-89'"}},
            "required": ["cwe_id"],
            "additionalProperties": False,
        },
    },
]


@dataclass
class ToolStats:
    calls: int = 0
    errors: int = 0
    sandbox_violations: int = 0
    by_name: dict[str, int] = field(default_factory=dict)


@dataclass
class ToolResult:
    content: str
    is_error: bool


class ToolExecutor:
    """Dispatches tool calls, never raises for model mistakes, records stats."""

    def __init__(self, sandbox: Sandbox, cwe: CweLookup | None = None, *, max_lines_per_read: int = 400) -> None:
        self.sandbox = sandbox
        self.cwe = cwe or CweLookup()
        self.max_lines_per_read = max_lines_per_read
        self.stats = ToolStats()

    def execute(self, name: str, tool_input: Any) -> ToolResult:
        self.stats.calls += 1
        self.stats.by_name[name] = self.stats.by_name.get(name, 0) + 1
        try:
            if not isinstance(tool_input, dict):
                raise ToolInputError("tool input must be a JSON object")
            if name == "list_files":
                return ToolResult(self.sandbox.list_files(tool_input.get("path")), False)
            if name == "read_file":
                return ToolResult(
                    self.sandbox.read_file(
                        tool_input.get("path"),
                        tool_input.get("start_line", 1),
                        tool_input.get("end_line", -1),
                        self.max_lines_per_read,
                    ),
                    False,
                )
            if name == "lookup_cwe":
                return ToolResult(self.cwe.lookup(tool_input.get("cwe_id")), False)
            raise ToolInputError(f"unknown tool {name!r}; available: list_files, read_file, lookup_cwe")
        except SandboxViolation as exc:
            self.stats.errors += 1
            self.stats.sandbox_violations += 1
            return ToolResult(f"Refused: {exc}. Only files under {VIRTUAL_ROOT} can be read.", True)
        except ToolInputError as exc:
            self.stats.errors += 1
            return ToolResult(f"Error: {exc}", True)
