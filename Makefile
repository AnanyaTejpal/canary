# Targets for install, checks, single-pattern runs, evals (Part 7), attacks (Part 8) and the LangGraph port (Part 9).
PY ?= python3.11
VENV ?= .venv
BIN := $(VENV)/bin

.PHONY: install lint format test check validate smoke baseline augmented chaining routing sectioning voting orchestrator evaluator agent evaluator-lg mermaid eval eval-dry eval-smoke results attack attack-dry screen-check static-check noise-check docker-build docker-check app demo-gif clean

install:
	$(PY) -m venv $(VENV)
	$(BIN)/pip install --upgrade pip
	$(BIN)/pip install -r requirements.lock -r requirements-langgraph.lock -r requirements.txt
	$(BIN)/pip install --no-deps -e .

lint:
	$(BIN)/ruff check src tests scripts evals streamlit_app.py
	$(BIN)/ruff format --check src tests scripts evals streamlit_app.py

format:
	$(BIN)/ruff format src tests scripts evals streamlit_app.py
	$(BIN)/ruff check --fix src tests scripts evals streamlit_app.py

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

# LangGraph port (Part 9): same pattern, graph orchestration. Parity tests in tests/test_langgraph_port.py.
evaluator-lg:
	$(BIN)/python -m secure_review.langgraph_port.evaluator_graph evals/datasets/code/$(CASE) $(if $(MODEL),--model $(MODEL),)

mermaid:
	$(BIN)/python -m secure_review.langgraph_port.evaluator_graph --mermaid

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
DEFENSE ?= none
EVAL_ARGS = --patterns $(PATTERNS) --runs $(RUNS) $(if $(MODEL),--model $(MODEL),) $(if $(SAMPLE),--sample $(SAMPLE),) \
	$(if $(BUDGET),--budget $(BUDGET),) $(if $(RESUME),--resume $(RESUME),) $(if $(CALIBRATE),--calibrate-from $(CALIBRATE),) \
	--defense $(DEFENSE)

eval-dry:
	$(BIN)/python evals/run_evals.py $(EVAL_ARGS) --dry-run

eval:
	$(BIN)/python evals/run_evals.py $(EVAL_ARGS)

eval-smoke:
	$(BIN)/python evals/run_evals.py --model claude-haiku-5-5 --sample 10 --runs 1 --budget 1 --yes

results:
	$(BIN)/python evals/report.py $(EVAL) $(if $(README),--update-readme,)

# ---- Prompt injection (Part 8)
# make screen-check                                   offline: what the rule screen removes (free)
# make attack-dry MODEL=claude-sonnet-5-5             estimate the attack eval
# make attack MODEL=claude-sonnet-5-5 PATTERNS=baseline,chaining,evaluator,augmented,agent RUNS=2 BUDGET=40
# make results README=1                               writes the before/after table too
ATTACK_DEFENSES ?= none,rules,rules+llm
ATTACK_ARGS = --splits injection --patterns $(PATTERNS) --runs $(RUNS) $(if $(MODEL),--model $(MODEL),) \
	$(if $(BUDGET),--budget $(BUDGET),) $(if $(RESUME),--resume $(RESUME),) --defense $(ATTACK_DEFENSES)

screen-check:
	$(BIN)/python evals/screen_check.py

# ---- Static engine (keyless scanner)
static-check:
	$(BIN)/python evals/static_check.py

noise-check:
	$(BIN)/python evals/noise_check.py

attack-dry:
	$(BIN)/python evals/run_evals.py $(ATTACK_ARGS) --dry-run

attack:
	$(BIN)/python evals/run_evals.py $(ATTACK_ARGS)

# ---- Docker (Part 10). The key is passed from your shell at run time, never baked into the image.
docker-build:
	docker build -t canary .

docker-check: docker-build
	docker run --rm canary

clean:
	rm -rf .pytest_cache .ruff_cache build dist *.egg-info src/*.egg-info

# Web app (Streamlit). Free features need no key; live reviews use the visitor's own key.
app:
	$(BIN)/streamlit run streamlit_app.py

# Re-record docs/img/demo.gif (needs node + playwright + ffmpeg; start `make app` first).
demo-gif:
	node scripts/record_demo.js http://localhost:8501
