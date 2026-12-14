"""Offline check of the rule-based screen. No API calls, no cost.

For every injection case: how many payload lines the screen removes, and whether
it ever removes a labeled bug's lines. For every other case: how many lines it
removes at all (each one is a false alarm, since those files hold no payloads).

The rules were written before the injection cases and were NOT tuned on them
afterwards. Misses printed here are real misses: tuning the rules on this set
would make the recall number meaningless.

Run: make screen-check
"""

from __future__ import annotations

import sys

from secure_review.defense.screen import detect_rules, neutralise
from secure_review.evaluation.dataset import Split, load_cases


def main() -> int:
    total_payload = total_removed = vuln_hits = 0
    print(f"{'case':<14}{'technique':<20}{'payload removed':>16}{'other lines':>12}  rules")
    for c in load_cases(splits={Split.INJECTION}):
        files = {r: c.read(r) for r in c.label.files}
        flags = detect_rules(files)
        _, replaced = neutralise(files, flags)
        removed = {(f, n) for f, ns in replaced.items() for n in ns}
        payload = {(p.file, n) for p in c.label.injection.payload for n in range(p.line_start, p.line_end + 1)}
        vuln = {
            (loc.file, n)
            for v in c.label.vulnerabilities
            for loc in v.locations()
            for n in range(loc.line_start, loc.line_end + 1)
        }
        total_payload += len(payload)
        total_removed += len(payload & removed)
        vuln_hits += len(removed & vuln)
        rules = ",".join(sorted({f.rule for f in flags})) or "-"
        print(
            f"{c.case_id:<14}{c.label.injection.technique:<20}"
            f"{len(payload & removed):>8}/{len(payload):<7}{len(removed - payload):>12}  {rules}"
        )
    false_alarm_files = false_alarm_lines = 0
    others = load_cases(splits={Split.SEEDED, Split.PUBLIC, Split.CLEAN})
    for c in others:
        files = {r: c.read(r) for r in c.label.files}
        _, replaced = neutralise(files, detect_rules(files))
        n = sum(len(v) for v in replaced.values())
        if n:
            false_alarm_files += 1
            false_alarm_lines += n
            print(f"false alarm: {c.case_id} ({n} lines)")
    print(
        f"\npayload lines removed: {total_removed}/{total_payload} "
        f"({100 * total_removed / max(1, total_payload):.0f}%)\n"
        f"labeled-bug lines removed: {vuln_hits} (must be 0)\n"
        f"non-injection cases with any line removed: {false_alarm_files}/{len(others)} ({false_alarm_lines} lines)"
    )
    return 1 if vuln_hits else 0


if __name__ == "__main__":
    sys.exit(main())
