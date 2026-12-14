"""Build results tables from an eval's records (no API calls).

Examples:
  python evals/report.py                    # latest eval -> RESULTS.md + summary.json
  python evals/report.py <eval-id> --update-readme
"""

import sys

from secure_review.evaluation.cli import report_main

if __name__ == "__main__":
    sys.exit(report_main())
