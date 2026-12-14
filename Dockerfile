# Reproducible runtime for the eval. The API key is NOT baked in: pass it at run time.
#   docker build -t canary .
#   docker run --rm canary                                        # offline checks (lint, tests, labels)
#   docker run --rm -e ANTHROPIC_API_KEY canary \
#     python evals/run_evals.py --model claude-haiku-5-5 --sample 10 --runs 1 --budget 1 --yes
#   docker run --rm -e ANTHROPIC_API_KEY -v "$PWD/evals/results:/app/evals/results" canary \
#     python evals/run_evals.py --model claude-sonnet-5-5 --budget 200 --yes
FROM python:3.11-slim-bookworm

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1 \
    VENV=/opt/venv \
    RUFF_CACHE_DIR=/tmp/.ruff_cache

RUN useradd --create-home --uid 10001 reviewer

WORKDIR /app

# Dependencies first, so code edits don't invalidate this layer.
COPY requirements.lock requirements-langgraph.lock ./
RUN python -m venv $VENV \
 && $VENV/bin/pip install -r requirements.lock -r requirements-langgraph.lock

COPY --chown=reviewer:reviewer . .
RUN $VENV/bin/pip install --no-deps -e . \
 && mkdir -p traces evals/results \
 && chown reviewer:reviewer /app \
 && chown -R reviewer:reviewer traces evals/results

USER reviewer
ENV PATH="$VENV/bin:$PATH"
# Default: the same offline checks as CI. No network, no key needed.
CMD ["sh", "-c", "ruff check src tests scripts evals streamlit_app.py && ruff format --check src tests scripts evals streamlit_app.py && pytest -p no:cacheprovider && python evals/validate_labels.py && python evals/screen_check.py"]
