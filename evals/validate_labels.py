"""Validate every label file against the schema and the code it describes.

Checks: Pydantic schema, file name == case_id, listed files == files on disk,
line ranges inside the file, CWE ids in a known group, no answer-leaking words
in the code, CWE groups disjoint. Prints the dataset fingerprint on success.

Run: make validate   (exit code 1 on any problem, so CI can gate on it)
"""

from __future__ import annotations

import sys
from collections import Counter

from secure_review.evaluation.dataset import dataset_fingerprint, load_cases, validate_dataset


def main() -> int:
    errors = validate_dataset()
    if errors:
        for e in errors:
            print(f"ERROR {e}")
        print(f"\n{len(errors)} problem(s)")
        return 1
    cases = load_cases()
    splits = Counter(c.label.split.value for c in cases)
    langs = Counter(c.label.language.value for c in cases)
    n_vulns = sum(len(c.label.vulnerabilities) for c in cases)
    print(f"OK: {len(cases)} cases, {n_vulns} labeled vulnerabilities")
    print(f"splits: {dict(sorted(splits.items()))}  languages: {dict(sorted(langs.items()))}")
    print(f"fingerprint: {dataset_fingerprint()}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
