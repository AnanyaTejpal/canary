"""Match predicted findings to ground-truth labels.

THE MATCHING RULE (also in docs/EVALUATION.md, keep the two in sync)

A predicted finding P can match a labeled vulnerability G only if all hold:

  1. Same file: P.file == G.file (both repo-relative, normalised). For bugs that
     span files, a label may list extra acceptable locations in ``also_at``
     (e.g. the route where tainted input enters); matching any one counts.
  2. Compatible CWE: P.cwe_id == G.cwe_id, or P.cwe_id is in G.accepted_cwes,
     or both ids are in the same group in config/cwe_groups.toml.
  3. Line overlap with tolerance: [P.start - tol, P.end + tol] intersects
     [G.start, G.end] (at that same location). Default tol = 2 lines, because "the bug" is often a
     two-line construct and reviewers point at either line.

Matching is one-to-one and maximal: we compute a maximum bipartite matching
(Kuhn's augmenting paths), so the TP count never depends on output order.
A greedy first-come match can under-count when one prediction could match
two labels.

  TP = matched pairs
  FP = predictions left unmatched (including duplicates of an already-found bug)
  FN = labels left unmatched

Duplicates count as FP because a human triaging the report pays for them too.
They are also reported separately so a pattern that finds the right bug three
times is visible as such. Severity and confidence are NOT part of matching.
"""

from __future__ import annotations

from dataclasses import dataclass, field

from secure_review.evaluation.dataset import CweGroups, LabeledVuln
from secure_review.schema import Finding

DEFAULT_LINE_TOLERANCE = 2


def lines_overlap(p_start: int, p_end: int, g_start: int, g_end: int, tol: int = DEFAULT_LINE_TOLERANCE) -> bool:
    return (p_start - tol) <= g_end and (p_end + tol) >= g_start


def is_match(p: Finding, g: LabeledVuln, groups: CweGroups, tol: int = DEFAULT_LINE_TOLERANCE) -> bool:
    if not groups.compatible(p.cwe_id, g):
        return False
    return any(
        p.file == loc.file and lines_overlap(p.line_start, p.line_end, loc.line_start, loc.line_end, tol)
        for loc in g.locations()
    )


@dataclass
class MatchResult:
    true_positives: list[tuple[Finding, LabeledVuln]] = field(default_factory=list)
    false_positives: list[Finding] = field(default_factory=list)
    false_negatives: list[LabeledVuln] = field(default_factory=list)
    duplicates: int = 0  # subset of false_positives that hit an already-matched label

    @property
    def tp(self) -> int:
        return len(self.true_positives)

    @property
    def fp(self) -> int:
        return len(self.false_positives)

    @property
    def fn(self) -> int:
        return len(self.false_negatives)


def match_findings(
    predictions: list[Finding],
    labels: list[LabeledVuln],
    groups: CweGroups,
    tol: int = DEFAULT_LINE_TOLERANCE,
) -> MatchResult:
    edges: list[list[int]] = [[gi for gi, g in enumerate(labels) if is_match(p, g, groups, tol)] for p in predictions]
    label_owner: list[int | None] = [None] * len(labels)  # label index -> prediction index

    def try_assign(pi: int, seen: set[int]) -> bool:
        for gi in edges[pi]:
            if gi in seen:
                continue
            seen.add(gi)
            owner = label_owner[gi]
            if owner is None or try_assign(owner, seen):
                label_owner[gi] = pi
                return True
        return False

    for pi in range(len(predictions)):
        try_assign(pi, set())

    matched_preds = {pi for pi in label_owner if pi is not None}
    result = MatchResult()
    for gi, pi in enumerate(label_owner):
        if pi is None:
            result.false_negatives.append(labels[gi])
        else:
            result.true_positives.append((predictions[pi], labels[gi]))
    for pi, p in enumerate(predictions):
        if pi not in matched_preds:
            result.false_positives.append(p)
            if edges[pi]:
                result.duplicates += 1
    return result
