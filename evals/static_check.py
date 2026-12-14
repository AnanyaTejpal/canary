"""Score the keyless static engine on the labeled dataset with the benchmark's own matcher.

No API calls, no cost, deterministic. The rules were written with this dataset
in view, so this is a training-set score (an upper bound), not an estimate for
unseen code; `make noise-check` is the untuned counterpart.

Run: make static-check
"""

from __future__ import annotations

import sys

from secure_review.app.scan_core import engine_benchmark


def main() -> int:
    b = engine_benchmark()
    print(f"{'split':<10}{'TP':>5}{'FP':>5}{'FN':>5}")
    for split, (tp, fp, fn) in sorted(b.by_split.items()):
        print(f"{split:<10}{tp:>5}{fp:>5}{fn:>5}")
    print(
        f"\nlabeled bugs found: {b.tp}/{b.tp + b.fn} (recall {b.recall:.0%})\n"
        f"findings matching a label: {b.tp}/{b.tp + b.fp} (precision {b.precision:.0%})\n"
        f"clean cases with any finding: {b.clean_cases_flagged}/{b.clean_cases}\n\nmissed:"
    )
    for case, cwe, desc in b.missed:
        print(f"  {case:<14}{cwe:<9}{desc[:100]}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
