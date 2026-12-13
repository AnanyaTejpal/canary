"""Shared fixtures. No test touches the network or needs ANTHROPIC_API_KEY."""

from __future__ import annotations

import json
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest

from secure_review.config import Settings, load_settings
from secure_review.trace import Tracer

REPO_ROOT = Path(__file__).resolve().parents[1]


def make_response(
    text: str = '{"findings": []}',
    *,
    input_tokens: int = 1000,
    output_tokens: int = 500,
    cache_read: int = 0,
    cache_write: int = 0,
    stop_reason: str = "end_turn",
    model: str = "claude-opus-5-5",
    stop_details: Any = None,
    extra_blocks: list[Any] | None = None,
) -> SimpleNamespace:
    blocks = [SimpleNamespace(type="thinking", thinking="")] + (extra_blocks or [])
    blocks.append(SimpleNamespace(type="text", text=text))
    return SimpleNamespace(
        content=blocks,
        usage=SimpleNamespace(
            input_tokens=input_tokens,
            output_tokens=output_tokens,
            cache_read_input_tokens=cache_read,
            cache_creation_input_tokens=cache_write,
        ),
        stop_reason=stop_reason,
        stop_details=stop_details,
        model=model,
        _request_id="req_test",
    )


class FakeMessages:
    def __init__(self, responses: list[Any]) -> None:
        self.responses = list(responses)
        self.calls: list[dict[str, Any]] = []

    def create(self, **kwargs: Any) -> Any:
        self.calls.append(kwargs)
        nxt = self.responses.pop(0)
        if isinstance(nxt, Exception):
            raise nxt
        return nxt


class FakeAnthropic:
    """Mimics anthropic.Anthropic: .messages.create and .beta.messages.create share one queue."""

    def __init__(self, responses: list[Any]) -> None:
        self.messages = FakeMessages(responses)
        self.beta = SimpleNamespace(messages=self.messages)


@pytest.fixture
def settings() -> Settings:
    # Empty env so a developer's shell (SRA_MODEL etc.) cannot change test results.
    return load_settings(REPO_ROOT / "config" / "models.toml", env={})


@pytest.fixture
def tracer() -> Tracer:
    return Tracer("test-run", trace_dir=None)


def valid_finding(**overrides: Any) -> dict[str, Any]:
    f = {
        "file": "app/views.py",
        "line_start": 10,
        "line_end": 12,
        "cwe_id": "CWE-89",
        "severity": "high",
        "title": "SQL injection in search",
        "explanation": "User input is concatenated into a SQL query string.",
        "confidence": 0.9,
    }
    f.update(overrides)
    return f


def findings_json(*findings: dict[str, Any]) -> str:
    return json.dumps({"findings": list(findings)})
