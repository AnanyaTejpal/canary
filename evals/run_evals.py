"""Run the eval. Always prints a cost estimate first; ``--dry-run`` stops there.

Examples:
  python evals/run_evals.py --dry-run --model claude-opus-5-5
  python evals/run_evals.py --model claude-haiku-5-5 --sample 10 --runs 1 --budget 1 --yes
  python evals/run_evals.py --resume latest --budget 20
"""

import sys

from secure_review.evaluation.cli import eval_main
from secure_review.patterns.common import run_cli

if __name__ == "__main__":
    sys.exit(run_cli(eval_main))
