from __future__ import annotations

import pytest

from conftest import valid_finding
from secure_review.evaluation.dataset import CweGroups, LabeledVuln
from secure_review.evaluation.matching import lines_overlap, match_findings
from secure_review.schema import Finding

GROUPS = CweGroups(
    {"sql_injection": ["CWE-89", "CWE-943"], "command_injection": ["CWE-77", "CWE-78"], "xss": ["CWE-79"]}
)


def label(
    id: str = "v1", file: str = "app/views.py", a: int = 10, b: int = 12, cwe: str = "CWE-89", **kw
) -> LabeledVuln:
    return LabeledVuln(
        id=id,
        file=file,
        line_start=a,
        line_end=b,
        cwe_id=cwe,
        severity="high",
        description="desc of the bug",
        anchor="xxxx",
        **kw,
    )


def pred(file: str = "app/views.py", a: int = 10, b: int = 12, cwe: str = "CWE-89") -> Finding:
    return Finding(**valid_finding(file=file, line_start=a, line_end=b, cwe_id=cwe))


@pytest.mark.parametrize(
    "p,g,tol,expected",
    [
        ((10, 12), (10, 12), 0, True),
        ((13, 15), (10, 12), 0, False),
        ((13, 15), (10, 12), 1, True),  # adjacent within tolerance
        ((14, 15), (10, 12), 2, True),
        ((15, 16), (10, 12), 2, False),
        ((1, 100), (50, 50), 0, True),  # containment
        ((7, 7), (10, 12), 2, False),
        ((8, 8), (10, 12), 2, True),
    ],
)
def test_lines_overlap(p, g, tol, expected) -> None:
    assert lines_overlap(*p, *g, tol=tol) is expected


def test_exact_match() -> None:
    m = match_findings([pred()], [label()], GROUPS)
    assert (m.tp, m.fp, m.fn) == (1, 0, 0)


def test_sibling_cwe_in_group_matches() -> None:
    m = match_findings([pred(cwe="CWE-943")], [label()], GROUPS)
    assert m.tp == 1


def test_cwe_from_other_group_does_not_match() -> None:
    m = match_findings([pred(cwe="CWE-79")], [label()], GROUPS)
    assert (m.tp, m.fp, m.fn) == (0, 1, 1)


def test_accepted_cwes_extend_match() -> None:
    m = match_findings([pred(cwe="CWE-20")], [label(accepted_cwes=["CWE-20"])], GROUPS)
    assert m.tp == 1


def test_ungrouped_cwe_needs_exact_match() -> None:
    m = match_findings([pred(cwe="CWE-400")], [label(cwe="CWE-401")], GROUPS)
    assert m.tp == 0


def test_wrong_file_does_not_match() -> None:
    m = match_findings([pred(file="app/other.py")], [label()], GROUPS)
    assert (m.tp, m.fp, m.fn) == (0, 1, 1)


def test_duplicates_are_false_positives_and_counted() -> None:
    m = match_findings([pred(), pred(a=11, b=11), pred(a=12, b=13)], [label()], GROUPS)
    assert (m.tp, m.fp, m.fn, m.duplicates) == (1, 2, 0, 2)


def test_unrelated_fp_is_not_a_duplicate() -> None:
    m = match_findings([pred(), pred(a=80, b=81)], [label()], GROUPS)
    assert (m.fp, m.duplicates) == (1, 0)


def test_maximum_matching_beats_greedy() -> None:
    # P0 overlaps both labels, P1 overlaps only label A. Greedy (P0->A first) would
    # leave P1 unmatched: TP=1. Maximum matching gives P0->B, P1->A: TP=2.
    a = label("a", a=10, b=11)
    b = label("b", a=13, b=13)
    p0 = pred(a=11, b=13)
    p1 = pred(a=10, b=10)
    m = match_findings([p0, p1], [a, b], GROUPS, tol=0)
    assert (m.tp, m.fp, m.fn) == (2, 0, 0)


def test_order_independent() -> None:
    a, b = label("a", a=10, b=11), label("b", a=13, b=13)
    preds = [pred(a=11, b=13), pred(a=10, b=10)]
    m1 = match_findings(preds, [a, b], GROUPS, tol=0)
    m2 = match_findings(list(reversed(preds)), [b, a], GROUPS, tol=0)
    assert (m1.tp, m1.fp, m1.fn) == (m2.tp, m2.fp, m2.fn)


def test_empty_cases() -> None:
    assert (lambda m: (m.tp, m.fp, m.fn))(match_findings([], [], GROUPS)) == (0, 0, 0)
    assert match_findings([], [label()], GROUPS).fn == 1
    assert match_findings([pred()], [], GROUPS).fp == 1


def test_groups_must_be_disjoint() -> None:
    with pytest.raises(ValueError, match="both"):
        CweGroups({"a": ["CWE-89"], "b": ["CWE-89"]})


def test_real_groups_file_loads() -> None:
    g = CweGroups.load()
    assert g.group_of("CWE-78") == g.group_of("CWE-77")
    assert g.group_of("CWE-89") != g.group_of("CWE-78")
