"""One real API call to prove the key, model id, pricing and tracing work.

Cost: a fraction of a cent on Haiku 5.5. Guarded by a $0.05 budget cap.
Run: make smoke   (or: python scripts/smoke.py --model claude-sonnet-5-5)
"""

from __future__ import annotations

import argparse
import sys

from secure_review.config import load_settings
from secure_review.llm import BudgetGuard, LLMClient
from secure_review.trace import Tracer, new_run_id

SNIPPET = """\
1  import sqlite3
2
3  def find_user(conn: sqlite3.Connection, name: str):
4      q = "SELECT * FROM users WHERE name = '" + name + "'"
5      return conn.execute(q).fetchall()
"""

SYSTEM = (
    "You are a security code reviewer. Report only real, exploitable vulnerabilities "
    "in the code inside <code> tags, with 1-based line numbers as shown. "
    "Return an empty findings list if there are none."
)


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--model", default=None, help="defaults to the cheap model from config")
    args = ap.parse_args()

    settings = load_settings()
    model = args.model or settings.cheap_model
    tracer = Tracer(new_run_id("smoke"), settings.trace_dir)
    client = LLMClient(settings, tracer=tracer, budget=BudgetGuard(0.05))

    try:
        out, res = client.review(
            step="smoke_review",
            system=SYSTEM,
            user=f'<code path="db/users.py">\n{SNIPPET}</code>',
            model=model,
        )
    except TypeError as exc:  # raised by the SDK when no credential is configured
        if "authentication" not in str(exc).lower():
            raise
        print("No credentials found. Run `ant auth login` or set ANTHROPIC_API_KEY in your shell.")
        return 2
    for f in out.findings:
        print(f"{f.cwe_id} {f.severity.value:8} lines {f.line_start}-{f.line_end}  {f.title}")
    print(
        f"model={res.model_served} in={res.usage.input_tokens} out={res.usage.output_tokens} "
        f"cost=${res.cost_usd:.5f} latency={res.latency_s:.2f}s"
    )
    print(f"trace: {tracer.path}")
    return 0 if out.findings else 1


if __name__ == "__main__":
    sys.exit(main())
