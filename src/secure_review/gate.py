"""Programmatic gate: deterministic checks a finding must pass before it is reported.

This is the "gate" from prompt chaining in Building effective agents: plain code,
no model, between an LLM step and the output. It cannot make a finding *more*
correct; it removes findings that are provably malformed or redundant, which is
cheap precision. Each rejection is traced with its reason.

Checks, in order (first failure wins):
  unknown_file    the finding names a file that was not reviewed
  beyond_eof      the line range runs past the end of the file
  empty_range     every line in the range is blank or a comment
  low_confidence  confidence below settings.patterns.gate_min_confidence
  duplicate       same file, same CWE group, overlapping lines as a higher-confidence finding
"""

from __future__ import annotations

from dataclasses import dataclass, field

from secure_review.evaluation.dataset import CweGroups
from secure_review.schema import Finding

_COMMENT_PREFIXES = ("#", "//", "/*", "*", "*/", '"""', "'''")


@dataclass
class GateDecision:
    kept: list[Finding] = field(default_factory=list)
    rejected: list[tuple[Finding, str]] = field(default_factory=list)

    def counts(self) -> dict[str, int]:
        out: dict[str, int] = {}
        for _, reason in self.rejected:
            out[reason] = out.get(reason, 0) + 1
        return out


def _is_code(line: str) -> bool:
    s = line.strip()
    return bool(s) and not s.startswith(_COMMENT_PREFIXES)


def _group_key(cwe: str, groups: CweGroups) -> str:
    return groups.group_of(cwe) or cwe


def gate_findings(
    findings: list[Finding],
    files: dict[str, str],
    *,
    min_confidence: float,
    groups: CweGroups | None = None,
) -> GateDecision:
    groups = groups or CweGroups.load()
    lines_by_file = {path: text.splitlines() for path, text in files.items()}
    decision = GateDecision()
    survivors: list[Finding] = []

    for f in findings:
        lines = lines_by_file.get(f.file)
        if lines is None:
            decision.rejected.append((f, "unknown_file"))
        elif f.line_end > len(lines):
            decision.rejected.append((f, "beyond_eof"))
        elif not any(_is_code(line) for line in lines[f.line_start - 1 : f.line_end]):
            decision.rejected.append((f, "empty_range"))
        elif f.confidence < min_confidence:
            decision.rejected.append((f, "low_confidence"))
        else:
            survivors.append(f)

    # Deduplicate: highest confidence first, drop anything overlapping a kept finding
    # in the same file and CWE group. Stable for equal confidence.
    for f in sorted(survivors, key=lambda x: -x.confidence):
        dup = any(
            k.file == f.file
            and _group_key(k.cwe_id, groups) == _group_key(f.cwe_id, groups)
            and k.line_start <= f.line_end
            and f.line_start <= k.line_end
            for k in decision.kept
        )
        if dup:
            decision.rejected.append((f, "duplicate"))
        else:
            decision.kept.append(f)
    decision.kept.sort(key=lambda x: (x.file, x.line_start))
    return decision
