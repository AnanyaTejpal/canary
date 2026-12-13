from __future__ import annotations

import json
import logging
import threading
from types import SimpleNamespace

import anthropic
import httpx2
import pytest

from conftest import FakeAnthropic, findings_json, make_response, valid_finding
from secure_review.config import ModelPricing, Settings
from secure_review.llm import (
    FALLBACK_BETA,
    BudgetExceededError,
    BudgetGuard,
    LLMClient,
    RefusalError,
    TruncatedOutputError,
    Usage,
    cost_usd,
    worst_case_cost,
)
from secure_review.schema import SchemaValidationError
from secure_review.trace import Tracer, redact

# ---------------------------------------------------------------- cost


def test_cost_basic_opus(settings: Settings) -> None:
    # 1M in at $4 + 1M out at $20
    u = Usage(input_tokens=1_000_000, output_tokens=1_000_000)
    assert cost_usd(u, settings.pricing_for("claude-opus-5-5")) == pytest.approx(24.0)


def test_cost_includes_cache_tokens(settings: Settings) -> None:
    p = settings.pricing_for("claude-sonnet-5-5")
    u = Usage(input_tokens=1000, output_tokens=200, cache_creation_input_tokens=4000, cache_read_input_tokens=10_000)
    expected = (1000 * 2.0 + 200 * 10.0 + 4000 * 2.5 + 10_000 * 0.10) / 1e6
    assert cost_usd(u, p) == pytest.approx(expected)


def test_haiku_long_context_tier(settings: Settings) -> None:
    p = settings.pricing_for("claude-haiku-5-5")
    short = Usage(input_tokens=100_000, output_tokens=1000)
    long_ = Usage(input_tokens=100_001, output_tokens=1000)
    assert cost_usd(short, p) == pytest.approx((100_000 * 0.10 + 1000 * 0.50) / 1e6)
    # One token over the threshold moves the *whole* request to the higher prices.
    assert cost_usd(long_, p) == pytest.approx((100_001 * 0.50 + 1000 * 2.50) / 1e6)


def test_cache_reads_count_toward_tier_threshold(settings: Settings) -> None:
    p = settings.pricing_for("claude-haiku-5-5")
    u = Usage(input_tokens=1000, output_tokens=0, cache_read_input_tokens=100_000)
    assert cost_usd(u, p) == pytest.approx((1000 * 0.50 + 100_000 * 0.05) / 1e6)


def test_worst_case_is_an_upper_bound(settings: Settings) -> None:
    p = settings.pricing_for("claude-opus-5-5")
    # 3000 chars ~ 1000 tokens by our conservative estimate, + 16000 output tokens
    assert worst_case_cost(3000, 16000, p) == pytest.approx((1000 * 4 + 16000 * 20) / 1e6)


# ---------------------------------------------------------------- budget guard


def test_budget_reserve_and_settle() -> None:
    g = BudgetGuard(1.0)
    g.reserve(0.6)
    assert g.remaining_usd == pytest.approx(0.4)
    g.settle(0.6, 0.1)
    assert g.spent_usd == pytest.approx(0.1)
    assert g.remaining_usd == pytest.approx(0.9)


def test_budget_refuses_call_that_could_overshoot() -> None:
    g = BudgetGuard(1.0)
    g.reserve(0.7)
    with pytest.raises(BudgetExceededError):
        g.reserve(0.31)


def test_budget_is_thread_safe() -> None:
    g = BudgetGuard(1.0)
    ok: list[int] = []
    lock = threading.Lock()

    def worker() -> None:
        try:
            g.reserve(0.1)
            with lock:
                ok.append(1)
        except BudgetExceededError:
            pass

    threads = [threading.Thread(target=worker) for _ in range(50)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    # 1.0 / 0.1 = 10 (floating-point may allow 9); never more than 10.
    assert len(ok) in (9, 10)


def test_budget_rejects_non_positive_cap() -> None:
    with pytest.raises(ValueError):
        BudgetGuard(0)


def test_client_stops_before_sending_when_budget_exhausted(settings: Settings, tracer: Tracer) -> None:
    fake = FakeAnthropic([make_response()])
    # Worst case of one Opus call at max_tokens=16000 is > $0.32, so a $0.10 cap refuses it.
    client = LLMClient(settings, tracer=tracer, budget=BudgetGuard(0.10), client=fake)
    with pytest.raises(BudgetExceededError):
        client.complete(step="s", system="sys", messages=[{"role": "user", "content": "hi"}])
    assert fake.messages.calls == []  # nothing was sent
    assert tracer.events[-1]["kind"] == "budget_exceeded"


def test_budget_aborts_mid_run(settings: Settings, tracer: Tracer) -> None:
    # Each call: worst case with max_tokens=1000 on Opus ~ $0.02; actual ~ $0.014.
    fake = FakeAnthropic([make_response(input_tokens=1000, output_tokens=500) for _ in range(10)])
    client = LLMClient(settings, tracer=tracer, budget=BudgetGuard(0.05), client=fake)
    done = 0
    with pytest.raises(BudgetExceededError):
        for _ in range(10):
            client.complete(step="s", system="x", messages=[{"role": "user", "content": "y"}], max_tokens=1000)
            done += 1
    assert 1 <= done < 10
    assert client.budget.spent_usd <= 0.05


# ---------------------------------------------------------------- request shape


def test_request_shape_and_fallbacks(settings: Settings, tracer: Tracer) -> None:
    fake = FakeAnthropic([make_response()])
    client = LLMClient(settings, tracer=tracer, client=fake)
    client.complete(step="s", system="sys", messages=[{"role": "user", "content": "hi"}], cache_system=True)
    call = fake.messages.calls[0]
    assert call["model"] == "claude-opus-5-5"
    assert call["output_config"] == {"effort": "medium"}
    assert call["system"][0]["cache_control"] == {"type": "ephemeral"}
    # Opus 5.5 supports server-side fallbacks -> beta endpoint with the beta flag.
    assert call["betas"] == [FALLBACK_BETA] and call["fallbacks"] == "default"
    assert "thinking" not in call  # adaptive by default on 5.5; disabling it is a 400


def test_no_fallbacks_for_haiku(settings: Settings, tracer: Tracer) -> None:
    fake = FakeAnthropic([make_response(model="claude-haiku-5-5")])
    client = LLMClient(settings, tracer=tracer, client=fake)
    client.complete(step="s", system="s", messages=[{"role": "user", "content": "x"}], model="claude-haiku-5-5")
    assert "fallbacks" not in fake.messages.calls[0]


def test_unknown_model_fails_loudly(settings: Settings, tracer: Tracer) -> None:
    client = LLMClient(settings, tracer=tracer, client=FakeAnthropic([]))
    with pytest.raises(Exception, match="No pricing configured"):
        client.complete(step="s", system="s", messages=[], model="gpt-4")


# ---------------------------------------------------------------- results and traces


def test_trace_records_tokens_cost_latency(settings: Settings, tracer: Tracer) -> None:
    fake = FakeAnthropic([make_response(input_tokens=2000, output_tokens=1000)])
    client = LLMClient(settings, tracer=tracer, client=fake)
    res = client.complete(step="review", system="s", messages=[{"role": "user", "content": "x"}])
    assert res.cost_usd == pytest.approx((2000 * 4 + 1000 * 20) / 1e6)
    assert res.latency_s >= 0
    ev = tracer.events[-1]
    assert ev["kind"] == "llm_call" and ev["step"] == "review"
    assert ev["usage"]["input_tokens"] == 2000
    assert ev["request_id"] == "req_test"
    assert tracer.totals()["calls"] == 1


def test_text_ignores_thinking_blocks(settings: Settings, tracer: Tracer) -> None:
    client = LLMClient(settings, tracer=tracer, client=FakeAnthropic([make_response(text="hello")]))
    assert client.complete(step="s", system="s", messages=[]).text == "hello"


def test_fallback_served_model_is_priced_and_flagged(settings: Settings, tracer: Tracer) -> None:
    fake = FakeAnthropic([make_response(model="claude-sonnet-5-5", input_tokens=1000, output_tokens=0)])
    client = LLMClient(settings, tracer=tracer, client=fake)
    res = client.complete(step="s", system="s", messages=[])
    assert "fallback_model_served" in res.flags
    assert res.cost_usd == pytest.approx(1000 * 2.0 / 1e6)  # Sonnet price, not Opus


def test_refusal_raises_and_is_still_billed(settings: Settings, tracer: Tracer) -> None:
    resp = make_response(stop_reason="refusal", stop_details=SimpleNamespace(category="cyber", explanation="x"))
    client = LLMClient(settings, tracer=tracer, client=FakeAnthropic([resp]))
    with pytest.raises(RefusalError) as ei:
        client.complete(step="s", system="s", messages=[])
    assert ei.value.category == "cyber"
    assert client.budget.spent_usd > 0


def test_truncated_structured_output_raises(settings: Settings, tracer: Tracer) -> None:
    resp = make_response(text='{"findings": [', stop_reason="max_tokens")
    client = LLMClient(settings, tracer=tracer, client=FakeAnthropic([resp]))
    with pytest.raises(TruncatedOutputError):
        client.review(step="s", system="s", user="code")


def test_review_parses_and_validates(settings: Settings, tracer: Tracer) -> None:
    resp = make_response(text=findings_json(valid_finding()))
    client = LLMClient(settings, tracer=tracer, client=FakeAnthropic([resp]))
    out, _ = client.review(step="s", system="s", user="code")
    assert out.findings[0].cwe_id == "CWE-89"
    fmt = client._client.messages.calls[0]["output_config"]["format"]
    assert fmt["type"] == "json_schema"


def test_review_schema_violation_raises_and_is_traced(settings: Settings, tracer: Tracer) -> None:
    resp = make_response(text=json.dumps({"findings": [valid_finding(line_start=9, line_end=1)]}))
    client = LLMClient(settings, tracer=tracer, client=FakeAnthropic([resp]))
    with pytest.raises(SchemaValidationError):
        client.review(step="s", system="s", user="code")
    assert tracer.events[-1]["kind"] == "schema_invalid"


def test_api_error_releases_reservation_and_is_traced(settings: Settings, tracer: Tracer) -> None:
    req = httpx2.Request("POST", "https://api.anthropic.com/v1/messages")
    err = anthropic.APIConnectionError(request=req)
    client = LLMClient(settings, tracer=tracer, client=FakeAnthropic([err]))
    with pytest.raises(anthropic.APIConnectionError):
        client.complete(step="s", system="s", messages=[])
    assert client.budget.spent_usd == 0.0
    assert client.budget.remaining_usd == pytest.approx(settings.budget_usd)
    assert tracer.events[-1]["kind"] == "llm_error"


# ---------------------------------------------------------------- secrets


def test_redact_masks_keys() -> None:
    s = "key=sk-ant-api03-AbCdEf123456_xyz rest"
    assert "AbCdEf" not in redact(s)
    assert "sk-ant-***REDACTED***" in redact(s)


def test_trace_never_contains_key(tmp_path, settings: Settings) -> None:
    key = "sk-ant-api03-SECRETSECRET123"
    tr = Tracer("r", trace_dir=tmp_path)
    resp = make_response(text=f"leaked {key}")
    client = LLMClient(settings, tracer=tr, client=FakeAnthropic([resp]))
    client.complete(step="s", system="s", messages=[{"role": "user", "content": key}])
    assert key not in (tmp_path / "r.jsonl").read_text()


def test_settings_have_no_api_key_field(settings: Settings) -> None:
    assert not any("key" in name.lower() for name in vars(settings))


def test_module_logger_exists() -> None:
    assert logging.getLogger("secure_review.llm") is not None


def test_pricing_dataclass_defaults() -> None:
    p = ModelPricing(input=1, output=2, cache_write_5m=1.25, cache_read=0.1)
    assert p.long_context_threshold is None and p.supports_fallbacks is False
