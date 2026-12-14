"""The owner-funded free AI review: configuration and every spending limit."""

from __future__ import annotations

import threading

import pytest

from secure_review.app.demo_key import DemoConfig, DemoLimitError, Ledger

KEY = "sk-ant-api03-" + "x" * 40


def cfg(tmp_path, **kw) -> DemoConfig:
    base = {"ANTHROPIC_API_KEY": KEY, "DEMO_LEDGER_PATH": str(tmp_path / "ledger.json")}
    return DemoConfig.from_secrets(base | kw)  # type: ignore[return-value]


class Clock:
    def __init__(self, t: float = 1_765_700_000.0) -> None:  # 2025-12-14
        self.t = t

    def __call__(self) -> float:
        return self.t


def test_no_secrets_means_no_demo() -> None:
    assert DemoConfig.from_secrets(None) is None
    assert DemoConfig.from_secrets({}) is None
    assert DemoConfig.from_secrets({"ANTHROPIC_API_KEY": "not-a-key"}) is None


def test_defaults_and_clamping(tmp_path) -> None:
    c = cfg(tmp_path)
    assert (c.monthly_cap_usd, c.daily_cap_usd, c.per_session, c.per_visitor_per_day) == (5.0, 0.25, 3, 5)
    c = cfg(tmp_path, DEMO_MONTHLY_CAP_USD="2", DEMO_DAILY_CAP_USD="999", DEMO_REVIEW_CAP_USD="nonsense")
    assert c.monthly_cap_usd == 2.0 and c.daily_cap_usd == 2.0 and c.review_cap_usd == 0.05


def test_visitor_id_is_a_salted_hash(tmp_path) -> None:
    c = cfg(tmp_path)
    vid = c.visitor_id("203.0.113.9", "s1")
    assert "203.0.113.9" not in vid and len(vid) == 16
    assert vid == c.visitor_id("203.0.113.9", "s2")  # same visitor across sessions
    assert c.visitor_id(None, "s1") != c.visitor_id(None, "s2")  # no IP: falls back to the session


def test_reserve_then_settle_records_actual_spend(tmp_path) -> None:
    led = Ledger(cfg(tmp_path), now=Clock())
    r = led.reserve("v", 0, 1000)
    assert led.status()["in_flight"] == pytest.approx(0.05)
    led.settle(r, 0.0123)
    s = led.status()
    assert s["in_flight"] == 0 and s["month_spent"] == pytest.approx(0.0123) and s["reviews"] == 1


def test_input_size_and_session_limits(tmp_path) -> None:
    c = cfg(tmp_path, DEMO_MAX_INPUT_CHARS="2000")
    led = Ledger(c, now=Clock())
    with pytest.raises(DemoLimitError, match="2,000 characters"):
        led.reserve("v", 0, 2001)
    with pytest.raises(DemoLimitError, match="This session"):
        led.reserve("v", c.per_session, 10)


def test_per_visitor_daily_limit_resets_next_day(tmp_path) -> None:
    clock = Clock()
    led = Ledger(cfg(tmp_path, DEMO_REVIEWS_PER_VISITOR_PER_DAY="2"), now=clock)
    for _ in range(2):
        led.settle(led.reserve("v", 0, 10), 0.001)
    with pytest.raises(DemoLimitError, match="today's 2"):
        led.reserve("v", 0, 10)
    led.reserve("other", 0, 10)  # a different visitor is unaffected
    clock.t += 86_400
    led.reserve("v", 0, 10)


def test_daily_cap_counts_in_flight_reservations(tmp_path) -> None:
    led = Ledger(cfg(tmp_path, DEMO_DAILY_CAP_USD="0.12", DEMO_REVIEWS_PER_VISITOR_PER_DAY="100"), now=Clock())
    led.reserve("a", 0, 10)
    led.reserve("b", 0, 10)  # 0.10 in flight
    with pytest.raises(DemoLimitError, match="Today's free AI review budget"):
        led.reserve("c", 0, 10)


def test_monthly_cap_blocks_until_next_month(tmp_path) -> None:
    clock = Clock()
    led = Ledger(
        cfg(tmp_path, DEMO_MONTHLY_CAP_USD="0.10", DEMO_DAILY_CAP_USD="0.10", DEMO_REVIEWS_PER_VISITOR_PER_DAY="100"),
        now=clock,
    )
    led.settle(led.reserve("a", 0, 10), 0.06)
    with pytest.raises(DemoLimitError):
        led.reserve("b", 0, 10)  # 0.06 spent + 0.05 worst case > 0.10
    clock.t += 86_400
    with pytest.raises(DemoLimitError, match="this month"):
        led.reserve("b", 0, 10)
    clock.t += 31 * 86_400
    led.reserve("b", 0, 10)


def test_orphaned_reservations_expire(tmp_path) -> None:
    clock = Clock()
    led = Ledger(cfg(tmp_path, DEMO_DAILY_CAP_USD="0.05", DEMO_REVIEWS_PER_VISITOR_PER_DAY="100"), now=clock)
    led.reserve("a", 0, 10)  # never settled: the session crashed
    with pytest.raises(DemoLimitError):
        led.reserve("b", 0, 10)
    clock.t += 601
    led.reserve("b", 0, 10)


def test_ledger_survives_a_new_process_and_a_corrupt_file(tmp_path) -> None:
    c = cfg(tmp_path)
    Ledger(c, now=Clock()).settle(Ledger(c, now=Clock()).reserve("v", 0, 10), 0.02)
    assert Ledger(c, now=Clock()).status()["month_spent"] == pytest.approx(0.02)
    c.ledger_path.write_text("{not json")
    assert Ledger(c, now=Clock()).status()["month_spent"] == 0.0  # fails safe to an empty ledger


def test_concurrent_reservations_never_exceed_the_cap(tmp_path) -> None:
    led = Ledger(cfg(tmp_path, DEMO_DAILY_CAP_USD="0.50", DEMO_REVIEWS_PER_VISITOR_PER_DAY="1000"), now=Clock())
    ok: list[int] = []

    def worker(i: int) -> None:
        try:
            led.reserve(f"v{i}", 0, 10)
            ok.append(i)
        except DemoLimitError:
            pass

    threads = [threading.Thread(target=worker, args=(i,)) for i in range(40)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    assert len(ok) == 10  # 10 x $0.05 = the $0.50 daily cap
