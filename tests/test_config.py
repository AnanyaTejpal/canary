from __future__ import annotations

from pathlib import Path

import pytest

from conftest import REPO_ROOT
from secure_review.config import ConfigError, load_settings

CFG = REPO_ROOT / "config" / "models.toml"


def test_defaults_from_file() -> None:
    s = load_settings(CFG, env={})
    assert s.default_model == "claude-opus-5-5"
    assert s.cheap_model == "claude-haiku-5-5"
    assert s.effort == "medium"
    assert s.budget_usd == 2.0


def test_env_overrides_file() -> None:
    s = load_settings(CFG, env={"SRA_MODEL": "claude-sonnet-5-5", "SRA_BUDGET_USD": "0.5"})
    assert s.default_model == "claude-sonnet-5-5"
    assert s.budget_usd == 0.5


def test_explicit_args_override_env() -> None:
    s = load_settings(CFG, model="claude-haiku-5-5", budget_usd=1.0, env={"SRA_MODEL": "claude-sonnet-5-5"})
    assert s.default_model == "claude-haiku-5-5" and s.budget_usd == 1.0


def test_unpriced_model_rejected() -> None:
    with pytest.raises(ConfigError, match="No pricing"):
        load_settings(CFG, model="claude-made-up-9", env={})


def test_bad_effort_rejected() -> None:
    with pytest.raises(ConfigError, match="effort"):
        load_settings(CFG, env={"SRA_EFFORT": "turbo"})


def test_non_positive_budget_rejected() -> None:
    with pytest.raises(ConfigError):
        load_settings(CFG, budget_usd=0, env={})


def test_missing_file(tmp_path: Path) -> None:
    with pytest.raises(ConfigError):
        load_settings(tmp_path / "nope.toml", env={})


def test_pattern_options_loaded() -> None:
    s = load_settings(CFG, env={})
    assert s.patterns.augmented_max_iterations == 8
    assert s.patterns.gate_min_confidence == 0.30
