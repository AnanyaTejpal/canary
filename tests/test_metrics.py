from __future__ import annotations

import pytest

from secure_review.evaluation.metrics import (
    FileOutcome,
    bootstrap_f1_ci,
    mean_std,
    percentile,
    prf,
    run_metrics,
)


def fo(
    case: str = "c",
    split: str = "seeded",
    tp: int = 0,
    fp: int = 0,
    fn: int = 0,
    cost: float = 0.01,
    lat: float = 1.0,
    flags=(),
):
    return FileOutcome(case, split, tp, fp, fn, 0, cost, lat, tuple(flags))


def test_prf_basic() -> None:
    p, r, f = prf(tp=6, fp=2, fn=4)
    assert p == pytest.approx(0.75)
    assert r == pytest.approx(0.6)
    assert f == pytest.approx(2 * 0.75 * 0.6 / 1.35)


def test_prf_undefined_cases() -> None:
    assert prf(0, 0, 5) == (None, 0.0, None)  # no predictions: precision undefined
    assert prf(0, 3, 0) == (0.0, None, None)  # no labels: recall undefined
    assert prf(0, 2, 2) == (0.0, 0.0, 0.0)


def test_run_metrics_micro_average() -> None:
    # Micro: (1+9)/(1+9+0+1) not mean of per-file precisions.
    outcomes = [fo("a", tp=1, fp=1), fo("b", tp=9, fp=0, fn=1)]
    m = run_metrics(outcomes)
    assert (m.tp, m.fp, m.fn) == (10, 1, 1)
    assert m.precision == pytest.approx(10 / 11)
    assert m.recall == pytest.approx(10 / 11)


def test_clean_file_fp_rate_and_errors() -> None:
    outcomes = [
        fo("c1", "clean", fp=2),
        fo("c2", "clean"),
        fo("c3", "clean"),
        fo("c4", "clean", fp=1),
        fo("s1", tp=1, flags=["refusal:cyber"]),
    ]
    m = run_metrics(outcomes)
    assert m.clean_file_fp_rate == pytest.approx(0.5)
    assert m.error_files == 1


def test_clean_rate_none_without_clean_files() -> None:
    assert run_metrics([fo(tp=1)]).clean_file_fp_rate is None


def test_cost_and_latency() -> None:
    outcomes = [fo(cost=0.01, lat=x) for x in [1, 2, 3, 4, 10]]
    m = run_metrics(outcomes)
    assert m.cost_per_file == pytest.approx(0.01)
    assert m.latency_p50 == pytest.approx(3)
    assert m.latency_p95 == pytest.approx(4 + 0.8 * 6)  # rank 3.8 -> 4 + 0.8*(10-4)


@pytest.mark.parametrize("q,expected", [(0, 1), (100, 4), (50, 2.5), (25, 1.75)])
def test_percentile_linear(q: float, expected: float) -> None:
    assert percentile([4, 1, 3, 2], q) == pytest.approx(expected)


def test_percentile_errors() -> None:
    with pytest.raises(ValueError):
        percentile([], 50)
    with pytest.raises(ValueError):
        percentile([1], 101)


def test_mean_std() -> None:
    ms = mean_std([0.5, 0.7, 0.6])
    assert ms.mean == pytest.approx(0.6)
    assert ms.std == pytest.approx(0.1)
    assert ms.fmt(2) == "0.60 ± 0.10"


def test_mean_std_ignores_none_and_handles_single() -> None:
    assert mean_std([None, 0.4]).std is None
    assert mean_std([None, None]).fmt() == "n/a"


def test_run_metrics_rejects_empty() -> None:
    with pytest.raises(ValueError):
        run_metrics([])


def test_bootstrap_ci_is_deterministic_and_brackets_point_estimate() -> None:
    outcomes = [fo(str(i), tp=i % 3, fp=i % 2, fn=(i + 1) % 2) for i in range(30)]
    ci1 = bootstrap_f1_ci(outcomes, seed=1)
    ci2 = bootstrap_f1_ci(outcomes, seed=1)
    assert ci1 == ci2
    point = run_metrics(outcomes).f1
    assert ci1 is not None and point is not None
    assert ci1[0] <= point <= ci1[1]


def test_bootstrap_ci_empty() -> None:
    assert bootstrap_f1_ci([]) is None
