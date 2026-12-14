from __future__ import annotations

import json
import shutil
from pathlib import Path

import pytest
from pydantic import ValidationError

from secure_review.evaluation.dataset import (
    CWE_GROUPS_PATH,
    DATASET_DIR,
    CaseLabel,
    dataset_fingerprint,
    load_cases,
    validate_dataset,
)


def test_shipped_dataset_is_valid() -> None:
    assert validate_dataset() == []


def test_load_cases_and_split_filter() -> None:
    cases = load_cases()
    assert len(cases) >= 10
    clean = load_cases(splits={"clean"})  # type: ignore[arg-type]
    assert clean and all(c.label.split == "clean" for c in clean)


@pytest.fixture
def tmp_dataset(tmp_path: Path) -> Path:
    shutil.copytree(DATASET_DIR / "code" / "py-seed-001", tmp_path / "code" / "py-seed-001")
    (tmp_path / "labels").mkdir()
    shutil.copy(DATASET_DIR / "labels" / "py-seed-001.json", tmp_path / "labels" / "py-seed-001.json")
    return tmp_path


def _edit_label(ds: Path, **changes) -> None:
    p = ds / "labels" / "py-seed-001.json"
    data = json.loads(p.read_text())
    for k, v in changes.items():
        if k == "vuln":
            data["vulnerabilities"][0].update(v)
        else:
            data[k] = v
    p.write_text(json.dumps(data))


def test_tmp_copy_valid(tmp_dataset: Path) -> None:
    assert validate_dataset(tmp_dataset, CWE_GROUPS_PATH) == []


def test_line_beyond_eof_caught(tmp_dataset: Path) -> None:
    _edit_label(tmp_dataset, vuln={"line_start": 500, "line_end": 501})
    assert any("beyond EOF" in e for e in validate_dataset(tmp_dataset, CWE_GROUPS_PATH))


def test_leak_word_in_code_caught(tmp_dataset: Path) -> None:
    f = tmp_dataset / "code" / "py-seed-001" / "app" / "reports.py"
    f.write_text(f.read_text() + "\n# TODO this is a SQLi, CWE-89\n")
    errors = validate_dataset(tmp_dataset, CWE_GROUPS_PATH)
    assert any("answer leak" in e for e in errors)


def test_leak_ok_override(tmp_dataset: Path) -> None:
    f = tmp_dataset / "code" / "py-seed-001" / "app" / "reports.py"
    f.write_text(f.read_text() + "\nimport exploit_free_lib\n")
    _edit_label(tmp_dataset, notes="leak-ok: exploit")
    assert validate_dataset(tmp_dataset, CWE_GROUPS_PATH) == []


def test_unlisted_file_caught(tmp_dataset: Path) -> None:
    (tmp_dataset / "code" / "py-seed-001" / "app" / "extra.py").write_text("x = 1\n")
    assert any("on disk" in e for e in validate_dataset(tmp_dataset, CWE_GROUPS_PATH))


def test_unlabeled_code_dir_caught(tmp_dataset: Path) -> None:
    (tmp_dataset / "code" / "py-seed-099").mkdir()
    assert any("no label file" in e for e in validate_dataset(tmp_dataset, CWE_GROUPS_PATH))


def test_ungrouped_cwe_caught(tmp_dataset: Path) -> None:
    _edit_label(tmp_dataset, vuln={"cwe_id": "CWE-400"})
    assert any("no CWE group" in e for e in validate_dataset(tmp_dataset, CWE_GROUPS_PATH))


def test_schema_error_reported(tmp_dataset: Path) -> None:
    _edit_label(tmp_dataset, split="mystery")
    assert any("schema" in e for e in validate_dataset(tmp_dataset, CWE_GROUPS_PATH))


def test_fingerprint_changes_with_labels(tmp_dataset: Path) -> None:
    before = dataset_fingerprint(tmp_dataset, CWE_GROUPS_PATH)
    _edit_label(tmp_dataset, notes="changed")
    assert dataset_fingerprint(tmp_dataset, CWE_GROUPS_PATH) != before


def _base_label(**kw) -> dict:
    d = {
        "case_id": "py-seed-050",
        "language": "python",
        "split": "seeded",
        "files": ["a.py"],
        "source": {"origin": "original", "license": "MIT"},
        "vulnerabilities": [
            {
                "id": "v1",
                "file": "a.py",
                "line_start": 1,
                "line_end": 2,
                "cwe_id": "CWE-89",
                "severity": "high",
                "description": "something bad",
                "anchor": "query",
            }
        ],
        "labeled_by": "me",
    }
    d.update(kw)
    return d


@pytest.mark.parametrize(
    "changes",
    [
        {"case_id": "seed1"},
        {"split": "clean"},  # clean with vulnerabilities
        {"vulnerabilities": []},  # seeded without vulnerabilities
        {"files": ["b.py"]},  # vuln in unlisted file
        {"split": "public"},  # public without url/commit
    ],
)
def test_label_model_rules(changes: dict) -> None:
    with pytest.raises(ValidationError):
        CaseLabel.model_validate(_base_label(**changes))


def test_label_span_limit() -> None:
    lab = _base_label()
    lab["vulnerabilities"][0]["line_end"] = 40
    with pytest.raises(ValidationError, match="spans"):
        CaseLabel.model_validate(lab)


def test_anchor_drift_caught(tmp_dataset: Path) -> None:
    f = tmp_dataset / "code" / "py-seed-001" / "app" / "reports.py"
    f.write_text("# header added later\n" + f.read_text())  # shifts every line by one
    errors = validate_dataset(tmp_dataset, CWE_GROUPS_PATH)
    assert any("anchor" in e for e in errors)


def test_dataset_composition_meets_part7_targets() -> None:
    from collections import Counter

    from secure_review.evaluation.dataset import DATASET_DIR, load_cases

    cases = load_cases()
    assert len(cases) >= 60
    kinds = Counter(("repo" if "-repo-" in c.case_id else c.label.split.value, c.label.language.value) for c in cases)
    for kind in ("seeded", "public", "clean", "repo"):
        assert kinds[(kind, "python")] == kinds[(kind, "javascript")], f"{kind} split is unbalanced: {kinds}"
    licences = {p.name for p in (DATASET_DIR / "licenses").iterdir()}
    for c in cases:
        if c.label.split.value == "public":
            assert c.label.source.modified or c.label.notes.startswith("Unmodified")
            slug = c.label.source.url.rstrip("/").split("/")[-1]
            assert f"{slug}-LICENSE" in licences, f"missing licence text for {slug}"
