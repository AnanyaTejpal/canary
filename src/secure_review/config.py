"""Load settings from config/models.toml plus environment overrides.

Precedence (highest first): explicit function argument > environment variable >
config file. The API key is deliberately NOT part of Settings: the Anthropic SDK
reads ANTHROPIC_API_KEY itself, so the key never passes through our objects,
traces or logs.
"""

from __future__ import annotations

import os
import tomllib
from dataclasses import dataclass, field
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]
DEFAULT_CONFIG_PATH = REPO_ROOT / "config" / "models.toml"

VALID_EFFORTS = {"low", "medium", "high", "xhigh", "max"}


class ConfigError(ValueError):
    """Raised for a missing or inconsistent configuration value."""


@dataclass(frozen=True)
class ModelPricing:
    """USD per million tokens for one model."""

    input: float
    output: float
    cache_write_5m: float
    cache_read: float
    supports_fallbacks: bool = False
    # Optional prompt-length tier (Haiku 5.5). None means a flat price.
    long_context_threshold: int | None = None
    long_input: float | None = None
    long_output: float | None = None
    long_cache_write_5m: float | None = None
    long_cache_read: float | None = None


@dataclass(frozen=True)
class PatternOptions:
    augmented_max_iterations: int = 8
    chaining_max_candidates: int = 8
    gate_min_confidence: float = 0.30
    tool_max_file_bytes: int = 200_000
    tool_max_lines_per_read: int = 400
    parallel_max_workers: int = 4
    voting_n: int = 3
    voting_threshold: int = 2
    routing_easy_uses_cheap_model: bool = True
    orchestrator_max_tasks: int = 6
    orchestrator_max_files_per_task: int = 4
    evaluator_max_rounds: int = 2
    agent_max_iterations: int = 15
    agent_max_usd_per_target: float = 0.75
    agent_stall_repeats: int = 3


@dataclass(frozen=True)
class Settings:
    default_model: str
    cheap_model: str
    max_tokens: int
    effort: str
    timeout_s: float
    max_retries: int
    fallbacks: str | None
    budget_usd: float
    pricing: dict[str, ModelPricing] = field(default_factory=dict)
    trace_dir: Path = REPO_ROOT / "traces"
    patterns: PatternOptions = field(default_factory=lambda: PatternOptions())

    def pricing_for(self, model: str) -> ModelPricing:
        try:
            return self.pricing[model]
        except KeyError:
            # Fail loudly: silently pricing an unknown model at $0 would make
            # the budget cap useless.
            raise ConfigError(
                f'No pricing configured for model {model!r}. Add a [pricing."{model}"] table to config/models.toml.'
            ) from None


def load_settings(
    path: Path | str | None = None,
    *,
    model: str | None = None,
    budget_usd: float | None = None,
    env: dict[str, str] | None = None,
) -> Settings:
    env = dict(os.environ) if env is None else env
    cfg_path = Path(path or env.get("SRA_CONFIG") or DEFAULT_CONFIG_PATH)
    if not cfg_path.is_file():
        raise ConfigError(f"Config file not found: {cfg_path}")
    with cfg_path.open("rb") as fh:
        raw = tomllib.load(fh)

    models = raw.get("models", {})
    request = raw.get("request", {})
    budget = raw.get("budget", {})

    pricing = {name: ModelPricing(**values) for name, values in raw.get("pricing", {}).items()}

    settings = Settings(
        default_model=model or env.get("SRA_MODEL") or models["default"],
        cheap_model=env.get("SRA_CHEAP_MODEL") or models["cheap"],
        max_tokens=int(env.get("SRA_MAX_TOKENS") or request.get("max_tokens", 16000)),
        effort=env.get("SRA_EFFORT") or request.get("effort", "medium"),
        timeout_s=float(request.get("timeout_s", 120.0)),
        max_retries=int(request.get("max_retries", 3)),
        fallbacks=request.get("fallbacks") or None,
        budget_usd=float(budget_usd if budget_usd is not None else env.get("SRA_BUDGET_USD") or budget["per_run_usd"]),
        pricing=pricing,
        trace_dir=Path(env.get("SRA_TRACE_DIR") or REPO_ROOT / "traces"),
        patterns=PatternOptions(**raw.get("patterns", {})),
    )
    _validate(settings)
    return settings


def _validate(s: Settings) -> None:
    if s.effort not in VALID_EFFORTS:
        raise ConfigError(f"effort must be one of {sorted(VALID_EFFORTS)}, got {s.effort!r}")
    if s.budget_usd <= 0:
        raise ConfigError("budget must be positive")
    if s.max_tokens <= 0:
        raise ConfigError("max_tokens must be positive")
    # Both configured models must be priced, otherwise the budget guard cannot work.
    s.pricing_for(s.default_model)
    s.pricing_for(s.cheap_model)
