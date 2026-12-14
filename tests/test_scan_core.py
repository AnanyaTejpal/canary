"""App-side scan inputs: paste, uploads, zip safety, history, filters."""

from __future__ import annotations

import io
import zipfile

import pytest

from secure_review.app import scan_core
from secure_review.app.scan_core import ScanInputError
from secure_review.engine.model import Finding, ScanReport


def make_zip(entries: dict[str, bytes], compress: int = zipfile.ZIP_DEFLATED) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", compress) as zf:
        for name, data in entries.items():
            zf.writestr(name, data)
    return buf.getvalue()


@pytest.mark.parametrize(
    ("name", "out"),
    [
        ("a/b.py", "a/b.py"),
        ("./a//b.py", "a/b.py"),
        ("..\\..\\x.py", None),
        ("/etc/x.py", None),
        ("C:/x.py", None),
        ("a/../b.py", None),
    ],
)
def test_clean_relpath(name: str, out: str | None) -> None:
    assert scan_core.clean_relpath(name) == out


def test_paste_validation() -> None:
    assert scan_core.files_from_paste("x = 1", "python") == {"pasted.py": "x = 1"}
    with pytest.raises(ScanInputError):
        scan_core.files_from_paste("   ", "python")
    with pytest.raises(ScanInputError):
        scan_core.files_from_paste("x", "cobol")


def test_zip_is_read_in_memory_and_filtered() -> None:
    data = make_zip(
        {
            "proj/app.py": b"x = 1\n",
            "proj/web/a.js": b"let a;\n",
            "proj/../evil.py": b"x\n",
            "proj/node_modules/x/i.js": b"x\n",
            "__MACOSX/proj/._app.py": b"\x00\x01",
            "proj/README.md": b"hi",
            "proj/bin.py": b"\xff\xfe",
        }
    )
    files, notes = scan_core.files_from_zip(data)
    assert files == {"app.py": "x = 1\n", "web/a.js": "let a;\n"}  # shared top folder stripped
    assert notes


def test_zip_bomb_member_is_skipped() -> None:
    data = make_zip({"a.py": b"x = 1\n", "bomb.py": b"#" * 5_000_000})
    files, _ = scan_core.files_from_zip(data)
    assert "bomb.py" not in files and "a.py" in files


def test_bad_zip_and_empty_zip() -> None:
    with pytest.raises(ScanInputError, match="valid zip"):
        scan_core.files_from_zip(b"nope")
    with pytest.raises(ScanInputError, match=r"No \.py"):
        scan_core.files_from_zip(make_zip({"README.md": b"hi"}))


def test_uploads_mix_files_and_zip() -> None:
    files, notes = scan_core.files_from_uploads(
        [("a.py", b"x=1\n"), ("notes.txt", b"hi"), ("p.zip", make_zip({"b.ts": b"let b = 1;\n"})), ("c.js", b"\xff")]
    )
    assert set(files) == {"a.py", "b.ts"}
    assert any("notes.txt" in n for n in notes) and any("c.js" in n for n in notes)
    with pytest.raises(ScanInputError):
        scan_core.files_from_uploads([])
    with pytest.raises(ScanInputError, match="larger than"):
        scan_core.files_from_uploads([("a.py", b"x" * (scan_core.MAX_UPLOAD_BYTES + 1))])


def test_history_is_capped_newest_first() -> None:
    h: list = []
    for i in range(scan_core.HISTORY_LIMIT + 3):
        h = scan_core.push_history(h, scan_core.HistoryEntry(f"s{i}", ScanReport("paste", {})))
    assert len(h) == scan_core.HISTORY_LIMIT and h[0].label == f"s{scan_core.HISTORY_LIMIT + 2}"


def test_filter_findings() -> None:
    f1 = Finding("CNY-PY-SQL", "canary-py", "SQL", "high", "high", "CWE-89", "routes/a.py", 1, 1, "m", "f")
    f2 = Finding("B113", "bandit", "timeout", "low", "low", "CWE-400", "lib/b.py", 1, 1, "m", "f")
    assert scan_core.filter_findings([f1, f2], {"high", "medium"}) == [f1]
    assert scan_core.filter_findings([f1, f2], {"high", "low"}, "cwe-400") == [f2]
    assert scan_core.filter_findings([f1, f2], {"high", "low"}, "routes/") == [f1]
