# Part 1 targets. eval / attack / docker targets arrive in Parts 7, 8 and 10.
PY ?= python3.11
VENV ?= .venv
BIN := $(VENV)/bin

.PHONY: install lint format test check smoke clean

install:
	$(PY) -m venv $(VENV)
	$(BIN)/pip install --upgrade pip
	$(BIN)/pip install -r requirements.lock
	$(BIN)/pip install --no-deps -e .

lint:
	$(BIN)/ruff check src tests scripts
	$(BIN)/ruff format --check src tests scripts

format:
	$(BIN)/ruff format src tests scripts
	$(BIN)/ruff check --fix src tests scripts

test:
	$(BIN)/pytest

check: lint test

# One real API call (~$0.001 on Haiku 5.5). Needs ANTHROPIC_API_KEY or `ant auth login`.
smoke:
	$(BIN)/python scripts/smoke.py

clean:
	rm -rf .pytest_cache .ruff_cache build dist *.egg-info src/*.egg-info
