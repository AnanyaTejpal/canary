# ruff: noqa: E501
"""How noisy is the static engine on mature, well-reviewed code it was NOT tuned on?

Downloads pinned releases of popular Python and Node web libraries from PyPI /
npm (sources only, read in memory), scans them with the same engine the app
uses, and prints findings per 1,000 lines by severity and rule. These packages
are not vulnerable apps, so most findings here are noise (or deliberate,
documented behaviour such as a test fixture's fake secret). This is the
honest counterweight to `make static-check`, whose dataset the rules were
written against.

Run: make noise-check   (needs network access to pypi.org / registry.npmjs.org)
"""

from __future__ import annotations

import sys
import urllib.request
from collections import Counter

from secure_review.engine.github import extract_sources
from secure_review.engine.scanner import Limits, reviewer_injection_flags, scan_files

PACKAGES = [
    ("flask 3.1.0", "https://files.pythonhosted.org/packages/source/f/flask/flask-3.1.0.tar.gz"),
    ("requests 2.32.3", "https://files.pythonhosted.org/packages/source/r/requests/requests-2.32.3.tar.gz"),
    ("django 5.1.4 (django/ only)", "https://files.pythonhosted.org/packages/source/D/Django/Django-5.1.4.tar.gz"),
    ("express 4.21.2", "https://registry.npmjs.org/express/-/express-4.21.2.tgz"),
    ("koa 2.15.3", "https://registry.npmjs.org/koa/-/koa-2.15.3.tgz"),
    ("fastify 5.2.0", "https://registry.npmjs.org/fastify/-/fastify-5.2.0.tgz"),
    ("axios 1.7.9", "https://registry.npmjs.org/axios/-/axios-1.7.9.tgz"),
]
LIMITS = Limits(max_files=3000, max_file_chars=400_000, max_total_chars=40_000_000, deadline_s=600)


def fetch(url: str) -> bytes:
    with urllib.request.urlopen(url, timeout=60) as resp:  # noqa: S310 - fixed https URLs above
        return resp.read()


def main() -> int:
    grand_lines = 0
    injection_lines = 0
    grand = Counter()
    rules = Counter()
    print(f"{'package':<30}{'files':>7}{'lines':>9}{'crit':>6}{'high':>6}{'med':>6}{'low':>6}{'per kLOC (med+)':>17}")
    for name, url in PACKAGES:
        data = fetch(url)
        _, files, _, _ = extract_sources(data, LIMITS)
        if name.startswith("django"):
            files = {k: v for k, v in files.items() if k.startswith("django/")}
        rep = scan_files(files, target=name, limits=LIMITS, shield=False)
        c = rep.counts()
        med_plus = c["critical"] + c["high"] + c["medium"]
        print(
            f"{name:<30}{rep.stats.files_scanned:>7}{rep.stats.lines_scanned:>9}{c['critical']:>6}{c['high']:>6}"
            f"{c['medium']:>6}{c['low']:>6}{1000 * med_plus / max(1, rep.stats.lines_scanned):>17.2f}"
        )
        injection_lines += len(reviewer_injection_flags(files))
        grand_lines += rep.stats.lines_scanned
        grand.update(c)
        rules.update(f.rule_id for f in rep.findings if f.severity in {"critical", "high", "medium"})
    med_plus = grand["critical"] + grand["high"] + grand["medium"]
    print(
        f"\nall: {grand_lines:,} lines, {med_plus} medium-or-higher findings = {1000 * med_plus / max(1, grand_lines):.2f} per 1,000 lines"
    )
    print(f"lines flagged as text aimed at AI reviewers: {injection_lines}")
    print("most frequent (medium+):", ", ".join(f"{r} {n}" for r, n in rules.most_common(10)))
    return 0


if __name__ == "__main__":
    sys.exit(main())
