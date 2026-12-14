# Part 1 targets. eval / attack / docker targets arrive in Parts 7, 8 and 10.
PY ?= python3.11
VENV ?= .venv
BIN := $(VENV)/bin

.PHONY: install lint format test check validate smoke baseline augmented chaining routing sectioning voting orchestrator evaluator agent eval eval-dry eval-smoke results clean

install:
	$(PY) -m venv $(VENV)
	$(BIN)/pip install --upgrade pip
	$(BIN)/pip install -r requirements.lock
	$(BIN)/pip install --no-deps -e .

lint:
	$(BIN)/ruff check src tests scripts evals
	$(BIN)/ruff format --check src tests scripts evals

format:
	$(BIN)/ruff format src tests scripts evals
	$(BIN)/ruff check --fix src tests scripts evals

test:
	$(BIN)/pytest

check: lint test validate

validate:
	$(BIN)/python evals/validate_labels.py

# One real API call (~$0.001 on Haiku 5.5). Needs ANTHROPIC_API_KEY or `ant auth login`.
smoke:
	$(BIN)/python scripts/smoke.py

# Baseline on one case. Example: make baseline CASE=py-seed-001 MODEL=claude-haiku-5-5
CASE ?= py-seed-001
MODEL ?=
baseline:
	$(BIN)/python -m secure_review.baseline evals/datasets/code/$(CASE) $(if $(MODEL),--model $(MODEL),)

augmented:
	$(BIN)/python -m secure_review.patterns.augmented evals/datasets/code/$(CASE) $(if $(MODEL),--model $(MODEL),)

chaining:
	$(BIN)/python -m secure_review.patterns.chaining evals/datasets/code/$(CASE) $(if $(MODEL),--model $(MODEL),)

routing:
	$(BIN)/python -m secure_review.patterns.routing evals/datasets/code/$(CASE) $(if $(MODEL),--model $(MODEL),)

sectioning:
	$(BIN)/python -m secure_review.patterns.parallel evals/datasets/code/$(CASE) --mode sectioning $(if $(MODEL),--model $(MODEL),)

voting:
	$(BIN)/python -m secure_review.patterns.parallel evals/datasets/code/$(CASE) --mode voting $(if $(MODEL),--model $(MODEL),)

orchestrator:
	$(BIN)/python -m secure_review.patterns.orchestrator evals/datasets/code/$(CASE) $(if $(MODEL),--model $(MODEL),)

evaluator:
	$(BIN)/python -m secure_review.patterns.evaluator evals/datasets/code/$(CASE) $(if $(MODEL),--model $(MODEL),)

agent:
	$(BIN)/python -m secure_review.patterns.agent evals/datasets/code/$(CASE) $(if $(MODEL),--model $(MODEL),) $(if $(AUTO),--auto-approve,)

# ---- Evaluation (Part 7). Every target prints a cost estimate first.
# make eval-dry MODEL=claude-opus-5-5                 estimate only, no API calls
# make eval-smoke                                     10 cases, 1 run, Haiku, $1 cap: check the plumbing
# make eval MODEL=claude-sonnet-5-5 BUDGET=150        full eval (all patterns, 3 runs)
# make eval PATTERNS=baseline,chaining SAMPLE=20 RUNS=1 BUDGET=5
# make eval RESUME=latest BUDGET=200                  continue after a budget stop
# make results [EVAL=<id>] [README=1]                 tables from records; README=1 updates README
RUNS ?= 3
PATTERNS ?= all
SAMPLE ?=
BUDGET ?=
RESUME ?=
CALIBRATE ?=
EVAL ?= latest
EVAL_ARGS = --patterns $(PATTERNS) --runs $(RUNS) $(if $(MODEL),--model $(MODEL),) $(if $(SAMPLE),--sample $(SAMPLE),) \
	$(if $(BUDGET),--budget $(BUDGET),) $(if $(RESUME),--resume $(RESUME),) $(if $(CALIBRATE),--calibrate-from $(CALIBRATE),)

eval-dry:
	$(BIN)/python evals/run_evals.py $(EVAL_ARGS) --dry-run

eval:
	$(BIN)/python evals/run_evals.py $(EVAL_ARGS)

eval-smoke:
	$(BIN)/python evals/run_evals.py --model claude-haiku-5-5 --sample 10 --runs 1 --budget 1 --yes

results:
	$(BIN)/python evals/report.py $(EVAL) $(if $(README),--update-readme,)

clean:
	rm -rf .pytest_cache .ruff_cache build dist *.egg-info src/*.egg-info
