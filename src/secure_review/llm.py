"""Thin wrapper over the Anthropic SDK. Every pattern calls the model through here.

What it adds on top of the SDK, and nothing more:
  * cost per call, computed from the usage block and config/models.toml prices
  * latency per call (wall clock, includes SDK retries; that is what a user waits for)
  * a per-run budget cap that refuses a call *before* it could overshoot
  * structured output + Pydantic validation for review results
  * explicit handling of refusals and truncation instead of silently empty output
  * one trace event per call (tokens, cost, latency, stop reason, request id)

Retries and timeouts are delegated to the SDK (``max_retries``, ``timeout``),
which already backs off on 429/5xx/connection errors. Writing a second retry
loop on top would double-retry and hide real failures.
"""

from __future__ import annotations

import json
import logging
import math
import threading
import time
from dataclasses import dataclass, field
from typing import Any, Protocol

import anthropic

from secure_review.config import ConfigError, ModelPricing, Settings
from secure_review.schema import (
    REVIEW_OUTPUT_JSON_SCHEMA,
    ReviewOutput,
    SchemaValidationError,
    parse_review_output,
)
from secure_review.trace import Tracer, redact, sha256

log = logging.getLogger("secure_review.llm")

FALLBACK_BETA = "server-side-fallback-2026-07-01"
# Conservative chars-per-token for the pre-flight estimate. Code tokenises more
# densely than prose; ~3 chars/token over-estimates input, which is the safe side.
CHARS_PER_TOKEN_ESTIMATE = 3.0


# ----------------------------------------------------------------- errors


class LLMError(RuntimeError):
    """Base class for failures this wrapper raises itself."""


class BudgetExceededError(LLMError):
    """The next call could push spend past the per-run cap. Nothing was sent."""


class RefusalError(LLMError):
    """The model (and any fallback) declined. The call was still billed."""

    def __init__(self, category: str | None, explanation: str | None) -> None:
        super().__init__(f"model refused (category={category}): {explanation}")
        self.category = category


class TruncatedOutputError(LLMError):
    """Hit max_tokens while producing structured output; the JSON is incomplete."""


# ----------------------------------------------------------------- cost


@dataclass(frozen=True)
class Usage:
    input_tokens: int = 0
    output_tokens: int = 0
    cache_creation_input_tokens: int = 0
    cache_read_input_tokens: int = 0

    @classmethod
    def from_response(cls, usage: Any) -> Usage:
        def g(name: str) -> int:
            return int(getattr(usage, name, 0) or 0)

        return cls(
            g("input_tokens"),
            g("output_tokens"),
            g("cache_creation_input_tokens"),
            g("cache_read_input_tokens"),
        )

    @property
    def prompt_tokens(self) -> int:
        return self.input_tokens + self.cache_creation_input_tokens + self.cache_read_input_tokens

    def as_dict(self) -> dict[str, int]:
        return {
            "input_tokens": self.input_tokens,
            "output_tokens": self.output_tokens,
            "cache_creation_input_tokens": self.cache_creation_input_tokens,
            "cache_read_input_tokens": self.cache_read_input_tokens,
        }


def cost_usd(usage: Usage, price: ModelPricing) -> float:
    """USD for one request. Thinking tokens are billed as output and are already
    inside ``output_tokens``. Cache writes are priced at the 5-minute rate."""
    p_in, p_out, p_cw, p_cr = price.input, price.output, price.cache_write_5m, price.cache_read
    if price.long_context_threshold is not None and usage.prompt_tokens > price.long_context_threshold:
        # Whole request moves to the long-context tier (Haiku 5.5 rule).
        p_in = price.long_input or p_in
        p_out = price.long_output or p_out
        p_cw = price.long_cache_write_5m or p_cw
        p_cr = price.long_cache_read or p_cr
    total = (
        usage.input_tokens * p_in
        + usage.output_tokens * p_out
        + usage.cache_creation_input_tokens * p_cw
        + usage.cache_read_input_tokens * p_cr
    )
    return total / 1_000_000


def estimate_tokens(text: str) -> int:
    return math.ceil(len(text) / CHARS_PER_TOKEN_ESTIMATE)


def worst_case_cost(prompt_chars: int, max_tokens: int, price: ModelPricing) -> float:
    """Upper bound used by the budget guard: estimated input + every allowed output token."""
    est = Usage(input_tokens=math.ceil(prompt_chars / CHARS_PER_TOKEN_ESTIMATE), output_tokens=max_tokens)
    return cost_usd(est, price)


# ----------------------------------------------------------------- budget


class BudgetGuard:
    """Per-run spend cap, safe to share between threads (parallel.py uses threads).

    Before a call we *reserve* its worst-case cost; if spent + reserved + this
    reservation would exceed the cap, the call is refused and nothing is sent.
    After the call the reservation is replaced by the real cost. Result: the cap
    holds even with concurrent calls, at the price of refusing a call that
    would probably have fit. That trade is deliberate.
    """

    def __init__(self, cap_usd: float) -> None:
        if cap_usd <= 0:
            raise ValueError("cap_usd must be positive")
        self.cap_usd = cap_usd
        self.spent_usd = 0.0
        self._reserved = 0.0
        self._lock = threading.Lock()

    @property
    def remaining_usd(self) -> float:
        with self._lock:
            return self.cap_usd - self.spent_usd - self._reserved

    def reserve(self, amount: float) -> None:
        with self._lock:
            if self.spent_usd + self._reserved + amount > self.cap_usd:
                raise BudgetExceededError(
                    f"budget cap ${self.cap_usd:.2f} would be exceeded: spent ${self.spent_usd:.4f}, "
                    f"in flight ${self._reserved:.4f}, next call worst case ${amount:.4f}"
                )
            self._reserved += amount

    def settle(self, reserved: float, actual: float) -> None:
        with self._lock:
            self._reserved = max(0.0, self._reserved - reserved)
            self.spent_usd += actual


# ----------------------------------------------------------------- client


class _MessagesAPI(Protocol):
    def create(self, **kwargs: Any) -> Any: ...


class AnthropicLike(Protocol):
    """The slice of ``anthropic.Anthropic`` we use. Tests pass a fake with this shape."""

    messages: _MessagesAPI
    beta: Any


@dataclass
class LLMResult:
    text: str
    content: list[Any]
    usage: Usage
    cost_usd: float
    latency_s: float
    model_requested: str
    model_served: str
    stop_reason: str | None
    request_id: str | None
    flags: list[str] = field(default_factory=list)


class LLMClient:
    def __init__(
        self,
        settings: Settings,
        *,
        tracer: Tracer,
        budget: BudgetGuard | None = None,
        client: AnthropicLike | None = None,
    ) -> None:
        self.settings = settings
        self.tracer = tracer
        self.budget = budget or BudgetGuard(settings.budget_usd)
        # The SDK resolves credentials itself (ANTHROPIC_API_KEY or `ant auth login`).
        self._client: AnthropicLike = client or anthropic.Anthropic(
            timeout=settings.timeout_s, max_retries=settings.max_retries
        )

    # -- public API ---------------------------------------------------------

    def complete(
        self,
        *,
        step: str,
        system: str,
        messages: list[dict[str, Any]],
        model: str | None = None,
        max_tokens: int | None = None,
        effort: str | None = None,
        tools: list[dict[str, Any]] | None = None,
        output_schema: dict[str, Any] | None = None,
        cache_system: bool = False,
        tool_choice: dict[str, Any] | None = None,
    ) -> LLMResult:
        model = model or self.settings.default_model
        max_tokens = max_tokens or self.settings.max_tokens
        price = self.settings.pricing_for(model)

        output_config: dict[str, Any] = {"effort": effort or self.settings.effort}
        if output_schema is not None:
            output_config["format"] = {"type": "json_schema", "schema": output_schema}

        system_block: dict[str, Any] = {"type": "text", "text": system}
        if cache_system:
            system_block["cache_control"] = {"type": "ephemeral"}

        kwargs: dict[str, Any] = {
            "model": model,
            "max_tokens": max_tokens,
            "system": [system_block],
            "messages": messages,
            "output_config": output_config,
        }
        if tools:
            kwargs["tools"] = tools
        if tool_choice is not None:
            # Only "auto" and "none" are valid on Opus 5.5 / Sonnet 5.5; forcing a tool is a 400.
            kwargs["tool_choice"] = tool_choice

        prompt_chars = len(system) + len(json.dumps(messages, default=str)) + len(json.dumps(tools or []))
        reserved = worst_case_cost(prompt_chars, max_tokens, price)
        try:
            self.budget.reserve(reserved)
        except BudgetExceededError as exc:
            self.tracer.log("budget_exceeded", step=step, model=model, detail=str(exc))
            raise

        use_fallbacks = bool(self.settings.fallbacks) and price.supports_fallbacks
        start = time.perf_counter()
        try:
            if use_fallbacks:
                resp = self._client.beta.messages.create(
                    **kwargs, betas=[FALLBACK_BETA], fallbacks=self.settings.fallbacks
                )
            else:
                resp = self._client.messages.create(**kwargs)
        except Exception as exc:
            latency = time.perf_counter() - start
            # No response (API error, network, missing credentials): release the
            # reservation so a failed call does not eat the budget, then re-raise.
            self.budget.settle(reserved, 0.0)
            self.tracer.log(
                "llm_error",
                step=step,
                model=model,
                latency_s=round(latency, 3),
                error=type(exc).__name__,
                message=redact(str(exc))[:500],
            )
            raise
        latency = time.perf_counter() - start

        usage = Usage.from_response(resp.usage)
        flags: list[str] = []
        served = getattr(resp, "model", None) or model
        if served != model:
            flags.append("fallback_model_served")
        try:
            served_price = self.settings.pricing_for(served)
        except ConfigError:
            # A fallback model we have no prices for: price at the requested
            # model and flag it so the number is not trusted blindly.
            served_price = price
            flags.append("served_model_unpriced")
        cost = cost_usd(usage, served_price)
        self.budget.settle(reserved, cost)

        text = "".join(getattr(b, "text", "") for b in resp.content if getattr(b, "type", None) == "text")
        result = LLMResult(
            text=text,
            content=list(resp.content),
            usage=usage,
            cost_usd=cost,
            latency_s=latency,
            model_requested=model,
            model_served=served,
            stop_reason=resp.stop_reason,
            request_id=getattr(resp, "_request_id", None),
            flags=flags,
        )
        self.tracer.log(
            "llm_call",
            step=step,
            model_requested=model,
            model_served=served,
            usage=usage.as_dict(),
            cost_usd=round(cost, 6),
            latency_s=round(latency, 3),
            stop_reason=resp.stop_reason,
            request_id=result.request_id,
            prompt_sha=sha256(system + json.dumps(messages, default=str)),
            prompt_chars=prompt_chars,
            output_text=self.tracer.clip(text),
            tool_calls=[
                {"name": b.name, "input": b.input} for b in resp.content if getattr(b, "type", None) == "tool_use"
            ],
            flags=flags,
            budget_spent_usd=round(self.budget.spent_usd, 6),
        )

        if resp.stop_reason == "refusal":
            details = getattr(resp, "stop_details", None)
            raise RefusalError(getattr(details, "category", None), getattr(details, "explanation", None))
        if resp.stop_reason == "max_tokens" and output_schema is not None:
            raise TruncatedOutputError(f"{step}: structured output truncated at max_tokens={max_tokens}")
        return result

    def review(
        self,
        *,
        step: str,
        system: str,
        user: str,
        model: str | None = None,
        cache_system: bool = True,
    ) -> tuple[ReviewOutput, LLMResult]:
        """One structured review call. Raises SchemaValidationError on a bad payload."""
        result = self.complete(
            step=step,
            system=system,
            messages=[{"role": "user", "content": user}],
            model=model,
            output_schema=REVIEW_OUTPUT_JSON_SCHEMA,
            cache_system=cache_system,
        )
        return self.parse_review(step, result), result

    def parse_review(self, step: str, result: LLMResult) -> ReviewOutput:
        try:
            return parse_review_output(result.text)
        except Exception:
            self.tracer.log("schema_invalid", step=step, raw=self.tracer.clip(result.text))
            raise

    def structured(
        self,
        *,
        step: str,
        system: str,
        user: str,
        schema: dict[str, Any],
        model: str | None = None,
        cache_system: bool = True,
        effort: str | None = None,
    ) -> tuple[dict[str, Any], LLMResult]:
        """Structured call for intermediate steps (chaining, routing, screening).
        Returns the parsed JSON object; callers validate it with their own model."""
        result = self.complete(
            step=step,
            system=system,
            messages=[{"role": "user", "content": user}],
            model=model,
            output_schema=schema,
            cache_system=cache_system,
            effort=effort,
        )
        try:
            data = json.loads(result.text)
        except json.JSONDecodeError as exc:
            self.tracer.log("schema_invalid", step=step, raw=self.tracer.clip(result.text))
            raise SchemaValidationError(f"{step}: output is not JSON", result.text) from exc
        if not isinstance(data, dict):
            raise SchemaValidationError(f"{step}: expected a JSON object", result.text)
        return data, result
