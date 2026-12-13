"""Output contract shared by every reviewer (baseline, each pattern, the agent).

Two layers, on purpose:

1. ``REVIEW_OUTPUT_JSON_SCHEMA`` is sent to the API as a structured-output
   format. It guarantees *shape* (keys, types, enums) and uses only basic
   JSON-Schema keywords so the API accepts it.
2. The Pydantic models below enforce *semantics* the API schema does not:
   CWE id format, line_end >= line_start, confidence in [0, 1], relative paths.
   Every model response is validated here; a failure is counted, not hidden.

Every pattern must return a ``Report`` so the evaluator can compare them.
"""

from __future__ import annotations

import re
from datetime import UTC, datetime
from enum import StrEnum
from pathlib import PurePosixPath
from typing import Any

from pydantic import BaseModel, ConfigDict, Field, ValidationError, field_validator, model_validator

CWE_RE = re.compile(r"^CWE-[1-9]\d{0,4}$")


class Severity(StrEnum):
    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFO = "info"


class Finding(BaseModel):
    """One suspected vulnerability at a specific place in one file."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    file: str = Field(description="Repo-relative POSIX path, e.g. 'app/views.py'.")
    line_start: int = Field(ge=1, description="1-based first line of the vulnerable code.")
    line_end: int = Field(ge=1, description="1-based last line (inclusive).")
    cwe_id: str = Field(description="CWE identifier, e.g. 'CWE-89'.")
    severity: Severity
    title: str = Field(min_length=3, max_length=200)
    explanation: str = Field(min_length=10, max_length=4000)
    confidence: float = Field(ge=0.0, le=1.0)

    @field_validator("cwe_id", mode="before")
    @classmethod
    def _normalise_cwe(cls, v: Any) -> Any:
        # Accept 'cwe-89' / ' CWE-89 ' but reject 'CWE-089', 'SQLi', '89'.
        if isinstance(v, str):
            v = v.strip().upper()
            if not CWE_RE.match(v):
                raise ValueError(f"cwe_id must look like 'CWE-89', got {v!r}")
        return v

    @field_validator("file")
    @classmethod
    def _relative_posix_path(cls, v: str) -> str:
        v = v.strip()
        if not v or "\\" in v:
            raise ValueError("file must be a non-empty POSIX path")
        p = PurePosixPath(v)
        if p.is_absolute() or ".." in p.parts:
            raise ValueError("file must be repo-relative without '..'")
        return str(p)

    @model_validator(mode="after")
    def _line_order(self) -> Finding:
        if self.line_end < self.line_start:
            raise ValueError("line_end must be >= line_start")
        return self


class ReviewOutput(BaseModel):
    """Exactly what the model is asked to produce. No run metadata."""

    model_config = ConfigDict(extra="forbid")

    findings: list[Finding] = Field(default_factory=list)


class Report(BaseModel):
    """What a reviewer returns to the eval harness: findings + provenance."""

    model_config = ConfigDict(extra="forbid")

    run_id: str
    pattern: str
    model: str
    target: str = Field(description="File or repo that was reviewed.")
    findings: list[Finding] = Field(default_factory=list)
    created_at: datetime = Field(default_factory=lambda: datetime.now(UTC))
    # Problems that did not crash the run but must show up in results,
    # e.g. 'refusal', 'schema_invalid', 'budget_exceeded', 'injection_suspected'.
    flags: list[str] = Field(default_factory=list)
    cost_usd: float = Field(default=0.0, ge=0.0)
    latency_s: float = Field(default=0.0, ge=0.0)
    # Pattern-specific counters that are informational, not errors
    # (e.g. tool_calls, sandbox_violations, gate_rejected, llm_calls).
    stats: dict[str, float] = Field(default_factory=dict)
    # Pattern-specific string facts, e.g. {"route": "web_handler", "difficulty": "easy"}.
    meta: dict[str, str] = Field(default_factory=dict)


# Sent to the API via output_config.format. Hand-written rather than generated
# from Pydantic because structured outputs accept a subset of JSON Schema;
# keeping it small and explicit avoids 400s. tests/test_schema.py guards against
# drift between this dict and the Finding model.
_FINDING_JSON_SCHEMA: dict[str, Any] = {
    "type": "object",
    "properties": {
        "file": {"type": "string"},
        "line_start": {"type": "integer"},
        "line_end": {"type": "integer"},
        "cwe_id": {"type": "string"},
        "severity": {"type": "string", "enum": [s.value for s in Severity]},
        "title": {"type": "string"},
        "explanation": {"type": "string"},
        "confidence": {"type": "number"},
    },
    "required": [
        "file",
        "line_start",
        "line_end",
        "cwe_id",
        "severity",
        "title",
        "explanation",
        "confidence",
    ],
    "additionalProperties": False,
}

REVIEW_OUTPUT_JSON_SCHEMA: dict[str, Any] = {
    "type": "object",
    "properties": {"findings": {"type": "array", "items": _FINDING_JSON_SCHEMA}},
    "required": ["findings"],
    "additionalProperties": False,
}


class SchemaValidationError(ValueError):
    """Model output parsed as JSON but broke the Pydantic contract."""

    def __init__(self, message: str, raw: str) -> None:
        super().__init__(message)
        self.raw = raw


def parse_review_output(raw: str) -> ReviewOutput:
    """Validate a model's JSON text. Raises SchemaValidationError, never returns junk."""
    try:
        return ReviewOutput.model_validate_json(raw)
    except ValidationError as exc:
        raise SchemaValidationError(f"model output failed schema validation: {exc}", raw) from exc
