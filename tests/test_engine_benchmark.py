"""Regression floor for the static engine on the labeled dataset (computed, not stored).

The rules were written with this dataset in view, so these are training-set
numbers; the test only stops a change from silently making them worse.
"""

from __future__ import annotations

import pytest

pytest.importorskip("bandit")
pytest.importorskip("tree_sitter")

from secure_review.app.scan_core import engine_benchmark


def test_engine_benchmark_floor() -> None:
    b = engine_benchmark()
    assert b.tp + b.fn == 67  # labeled bugs in seeded + public + clean splits
    assert b.tp >= 54
    assert b.fp <= 2
    assert b.clean_cases == 16 and b.clean_cases_flagged == 0
