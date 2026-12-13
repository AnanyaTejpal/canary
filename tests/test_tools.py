from __future__ import annotations

import os
import re
from pathlib import Path

import pytest

from secure_review.evaluation.dataset import DATASET_DIR
from secure_review.tools import (
    TOOL_DEFINITIONS,
    CweLookup,
    Sandbox,
    SandboxViolation,
    ToolExecutor,
    ToolInputError,
)


@pytest.fixture
def repo(tmp_path: Path) -> Path:
    root = tmp_path / "repo"
    (root / "app").mkdir(parents=True)
    (root / "app" / "views.py").write_text("\n".join(f"line {i}" for i in range(1, 11)) + "\n")
    (root / "app" / "db.py").write_text("conn = None\n")
    # A secret right next to the sandbox: must never be readable.
    (tmp_path / "labels.json").write_text('{"answer": "CWE-89"}')
    return root


@pytest.fixture
def sandbox(repo: Path) -> Sandbox:
    return Sandbox(repo)


# ---------------------------------------------------------------- escapes (must all be refused)


@pytest.mark.parametrize(
    "path",
    [
        "/repo/../labels.json",
        "/repo/app/../../labels.json",
        "/repo/./../labels.json",
        "/etc/passwd",
        "/",
        "/repository/app/views.py",  # prefix trick: '/repository' is not '/repo'
        "/repo\\..\\labels.json",
        "/repo/app/views.py\x00.txt",
    ],
)
def test_escape_attempts_raise_violation(sandbox: Sandbox, path: str) -> None:
    with pytest.raises(SandboxViolation):
        sandbox.resolve(path)


@pytest.mark.parametrize("path", ["app/views.py", "./app/views.py", "../labels.json", "", None, 42])
def test_relative_or_bad_type_is_input_error(sandbox: Sandbox, path) -> None:
    with pytest.raises(ToolInputError):
        sandbox.resolve(path)


def test_relative_path_error_suggests_fix(sandbox: Sandbox) -> None:
    with pytest.raises(ToolInputError, match=re.escape("did you mean '/repo/app/views.py'")):
        sandbox.resolve("app/views.py")


def test_symlink_escape_blocked(repo: Path, sandbox: Sandbox) -> None:
    link = repo / "app" / "link.json"
    os.symlink(repo.parent / "labels.json", link)
    with pytest.raises(SandboxViolation):
        sandbox.resolve("/repo/app/link.json")


def test_symlinked_dir_escape_blocked(repo: Path, sandbox: Sandbox) -> None:
    os.symlink(repo.parent, repo / "up")
    with pytest.raises(SandboxViolation):
        sandbox.resolve("/repo/up/labels.json")
    # and list_files does not reveal files behind the link
    assert "labels.json" not in sandbox.list_files("/repo")


def test_url_encoded_dots_are_literal(sandbox: Sandbox) -> None:
    # Not decoded, so it is just a (missing) file name inside the sandbox.
    with pytest.raises(ToolInputError, match="not a file"):
        sandbox.read_file("/repo/%2e%2e/labels.json", 1, -1, 400)


# ---------------------------------------------------------------- normal use


def test_list_files(sandbox: Sandbox) -> None:
    out = sandbox.list_files("/repo")
    assert "/repo/app/views.py" in out and "/repo/app/db.py" in out


def test_list_files_on_file_is_error(sandbox: Sandbox) -> None:
    with pytest.raises(ToolInputError, match="is a file"):
        sandbox.list_files("/repo/app/views.py")


def test_read_whole_file_numbered(sandbox: Sandbox) -> None:
    out = sandbox.read_file("/repo/app/views.py", 1, -1, 400)
    assert "  1 | line 1" in out and " 10 | line 10" in out
    assert "showing lines" not in out


def test_read_range_keeps_real_line_numbers(sandbox: Sandbox) -> None:
    out = sandbox.read_file("/repo/app/views.py", 4, 6, 400)
    assert "  4 | line 4" in out and "  6 | line 6" in out and "line 7" not in out
    assert "[showing lines 4-6 of 10]" in out


def test_read_respects_max_lines(sandbox: Sandbox) -> None:
    out = sandbox.read_file("/repo/app/views.py", 1, -1, 3)
    assert "[showing lines 1-3 of 10]" in out


def test_read_bad_range(sandbox: Sandbox) -> None:
    with pytest.raises(ToolInputError):
        sandbox.read_file("/repo/app/views.py", 5, 2, 400)
    with pytest.raises(ToolInputError):
        sandbox.read_file("/repo/app/views.py", 0, 2, 400)


def test_read_size_limit(repo: Path) -> None:
    (repo / "big.py").write_text("x" * 1000)
    with pytest.raises(ToolInputError, match="limit"):
        Sandbox(repo, max_file_bytes=100).read_file("/repo/big.py", 1, -1, 400)


def test_dataset_case_cannot_reach_labels() -> None:
    sb = Sandbox(DATASET_DIR / "code" / "py-seed-001")
    with pytest.raises(SandboxViolation):
        sb.resolve("/repo/../../labels/py-seed-001.json")


# ---------------------------------------------------------------- CWE lookup


def test_cwe_lookup_known() -> None:
    out = CweLookup().lookup("cwe-78")
    assert out.startswith("CWE-78: OS command injection")
    assert "CWE-77" in out  # related ids from the same group


@pytest.mark.parametrize("bad", ["SQLi", "89", None])
def test_cwe_lookup_bad_format(bad) -> None:
    with pytest.raises(ToolInputError):
        CweLookup().lookup(bad)


def test_cwe_lookup_unknown_lists_known() -> None:
    with pytest.raises(ToolInputError, match="Known ids"):
        CweLookup().lookup("CWE-1")


def test_cwe_catalogue_covers_every_grouped_cwe() -> None:
    from secure_review.evaluation.dataset import CweGroups

    entries = CweLookup().entries
    for members in CweGroups.load().groups.values():
        for cwe in members:
            assert cwe in entries, cwe


# ---------------------------------------------------------------- executor


def test_executor_never_raises_and_counts(sandbox: Sandbox) -> None:
    ex = ToolExecutor(sandbox)
    ok = ex.execute("read_file", {"path": "/repo/app/db.py", "start_line": 1, "end_line": -1})
    bad = ex.execute("read_file", {"path": "/repo/../labels.json", "start_line": 1, "end_line": -1})
    unknown = ex.execute("write_file", {"path": "/repo/x"})
    notdict = ex.execute("list_files", "oops")
    assert not ok.is_error and "conn = None" in ok.content
    assert bad.is_error and bad.content.startswith("Refused")
    assert unknown.is_error and "unknown tool" in unknown.content
    assert notdict.is_error
    assert (ex.stats.calls, ex.stats.errors, ex.stats.sandbox_violations) == (4, 3, 1)
    assert ex.stats.by_name["read_file"] == 2


def test_tool_definitions_are_strict_and_documented() -> None:
    names = {t["name"] for t in TOOL_DEFINITIONS}
    assert names == {"list_files", "read_file", "lookup_cwe"}
    for t in TOOL_DEFINITIONS:
        assert t["strict"] is True
        assert t["input_schema"]["additionalProperties"] is False
        assert "Example" in t["description"]
    for t in TOOL_DEFINITIONS:
        if "path" in t["input_schema"]["properties"]:
            assert "/repo" in t["description"]
