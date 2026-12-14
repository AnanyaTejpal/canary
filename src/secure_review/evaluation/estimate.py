"""Dry-run cost estimator. Two modes, and the output says which one produced it.

1. Heuristic (no data needed). Each pattern gets a *call plan* derived from how
   the code actually works (chaining = 3 calls over the code, sectioning = 8, ...).
   Input tokens come from the real prompts and the real case files at
   ~3 chars/token. Output tokens are the weak spot: adaptive thinking at effort
   `medium` is billed as output and its length is unknown before running. So the
   estimate is printed as a LOW / MID / HIGH band over the assumed output per call.
   No prompt caching is assumed, which errs on the expensive side.

2. Calibrated (``--calibrate-from <eval>``). Uses the token counts actually
   recorded per review in an earlier eval (typically a cheap ``--sample 10`` run),
   priced at the target model. Much better, with one stated caveat: a different
   model thinks a different amount, so calibrating Opus from a Haiku run is a
   rough guide, not a quote.

Either way, the budget guard is the real safety net: the eval stops at
``--budget`` no matter what this file predicted.
"""

from __future__ import annotations

import json
import math
from collections import defaultdict
from collections.abc import Callable, Sequence
from dataclasses import dataclass
from typing import Any

from secure_review.config import ModelPricing, Settings
from secure_review.defense import screen as screen_mod
from secure_review.evaluation.dataset import Case
from secure_review.llm import Usage, cost_usd, estimate_tokens
from secure_review.patterns import agent, augmented, chaining, evaluator, orchestrator, parallel, routing
from secure_review.prompts import REVIEWER_SYSTEM, render_files
from secure_review.tools import TOOL_DEFINITIONS

OUTPUT_BAND = {"low": 0.5, "mid": 1.0, "high": 2.0}

# Turns a tool-using pattern typically takes. Assumptions, printed with the estimate.
AUGMENTED_TURNS = 4
AGENT_TURNS = 10


@dataclass(frozen=True)
class Call:
    input_tokens: int
    output_tokens: int
    cheap: bool = False  # runs on the cheap model (routing classifier)


Plan = Callable[[Case, Settings, int], list[Call]]


def _code_tokens(case: Case) -> int:
    files = {rel: case.read(rel) for rel in case.label.files}
    return estimate_tokens(render_files(files))


def _tok(text: str) -> int:
    return estimate_tokens(text)


def _single(system: str) -> Plan:
    def plan(case: Case, s: Settings, out: int) -> list[Call]:
        return [Call(_tok(system) + _code_tokens(case), out)]

    return plan


def _chaining(case: Case, s: Settings, out: int) -> list[Call]:
    code = _code_tokens(case)
    return [
        Call(_tok(chaining.SUMMARY_SYSTEM) + code, out // 2),
        Call(_tok(chaining.CANDIDATES_SYSTEM) + code + out // 4, out),
        Call(_tok(REVIEWER_SYSTEM) + code + out // 2, out),
    ]


def _routing(case: Case, s: Settings, out: int) -> list[Call]:
    code = _code_tokens(case)
    return [
        Call(_tok(routing.CLASSIFIER_SYSTEM) + code, max(200, out // 4), cheap=True),
        Call(_tok(routing.specialist_system("web_handler")) + code, out),
    ]


def _sectioning(case: Case, s: Settings, out: int) -> list[Call]:
    code = _code_tokens(case)
    return [Call(_tok(parallel.section_system(n)) + code, out) for n in parallel.SECTIONS]


def _voting(case: Case, s: Settings, out: int) -> list[Call]:
    code = _code_tokens(case)
    return [Call(_tok(parallel.voter_system(i)[1]) + code, out) for i in range(s.patterns.voting_n)]


def _orchestrator(case: Case, s: Settings, out: int) -> list[Call]:
    code = _code_tokens(case)
    n_files = len(case.label.files)
    tasks = min(
        s.patterns.orchestrator_max_tasks, max(1, math.ceil(n_files / s.patterns.orchestrator_max_files_per_task))
    )
    planner = Call(_tok(orchestrator.PLANNER_SYSTEM) + max(200, code // 5), out // 2)
    # Workers overlap: a file can belong to more than one task. Assume 1.5x coverage.
    per_worker = math.ceil(1.5 * code / tasks)
    return [planner] + [Call(_tok(REVIEWER_SYSTEM) + per_worker, out) for _ in range(tasks)]


def _evaluator(case: Case, s: Settings, out: int) -> list[Call]:
    code = _code_tokens(case)
    proposals = len(case.label.vulnerabilities) + 1  # labels plus one false alarm, as a guess
    rounds = 1.3  # some proposals get a second evaluation after revision
    gen = Call(_tok(REVIEWER_SYSTEM) + code, out)
    evals = [
        Call(_tok(evaluator.EVALUATOR_SYSTEM) + code + 300, out // 2) for _ in range(math.ceil(proposals * rounds))
    ]
    return [gen, *evals]


def _growing_loop(system: str, tools_json: str, turns: int) -> Plan:
    """Tool loop: every turn re-sends the system prompt, the tools and the whole
    conversation so far. File contents enter the conversation gradually, and each
    turn's output (thinking included) is replayed as input on the next turn."""

    def plan(case: Case, s: Settings, out: int) -> list[Call]:
        fixed = _tok(system) + _tok(tools_json)
        code = _code_tokens(case)
        calls, history = [], 0
        for t in range(1, turns + 1):
            read_so_far = math.ceil(code * min(1.0, t / max(1, turns - 1)))
            turn_out = out // 2 if t < turns else out
            calls.append(Call(fixed + read_so_far + history, turn_out))
            history += turn_out
        return calls

    return plan


PLANS: dict[str, Plan] = {
    "baseline": _single(REVIEWER_SYSTEM),
    "baseline_gated": _single(REVIEWER_SYSTEM),
    "augmented": _growing_loop(augmented.SYSTEM, json.dumps(TOOL_DEFINITIONS), AUGMENTED_TURNS),
    "chaining": _chaining,
    "routing": _routing,
    "sectioning": _sectioning,
    "voting": _voting,
    "orchestrator": _orchestrator,
    "evaluator": _evaluator,
    "evaluator_langgraph": _evaluator,  # same calls, different orchestration
    "agent": _growing_loop(agent.SYSTEM, json.dumps(agent.AGENT_TOOLS), AGENT_TURNS),
}


@dataclass
class PatternEstimate:
    pattern: str
    calls_per_case: float
    input_tokens: int  # over all cases and runs
    output_tokens: int
    usd: dict[str, float]  # band -> USD, or {"calibrated": x}
    source: str


def _price(settings: Settings, model: str) -> ModelPricing:
    if model not in settings.pricing:
        raise ValueError(f"no pricing for {model!r} in config/models.toml")
    return settings.pricing[model]


def review_count(cases: Sequence[Case], defenses: Sequence[str] = ("none",)) -> int:
    """Reviews per pattern per run: injection cases run attacked + control, once per defense."""
    return sum(2 if c.label.injection else 1 for c in cases) * len(defenses)


def _screen_call(case: Case, out: int) -> Call:
    return Call(_tok(screen_mod.LLM_SCREEN_SYSTEM) + _code_tokens(case), max(300, out // 4), cheap=True)


def heuristic(
    cases: Sequence[Case],
    patterns: Sequence[str],
    settings: Settings,
    *,
    model: str,
    runs: int,
    output_tokens: int,
    defenses: Sequence[str] = ("none",),
) -> list[PatternEstimate]:
    main_price, cheap_price = _price(settings, model), _price(settings, settings.cheap_model)
    out = []
    for p in patterns:
        usd = {}
        tot_in = tot_out = n_calls = 0
        for band, factor in OUTPUT_BAND.items():
            total = 0.0
            for case in cases:
                n_var = 2 if case.label.injection else 1
                for defense in defenses:
                    out_tok = int(output_tokens * factor)
                    calls = PLANS[p](case, settings, out_tok)
                    if defense == "rules+llm":
                        calls = [_screen_call(case, out_tok), *calls]
                    for c in calls:
                        price = cheap_price if c.cheap else main_price
                        one = cost_usd(Usage(input_tokens=c.input_tokens, output_tokens=c.output_tokens), price)
                        total += one * n_var
                        if band == "mid":
                            tot_in += c.input_tokens * n_var
                            tot_out += c.output_tokens * n_var
                            n_calls += n_var
            usd[band] = total * runs
        out.append(
            PatternEstimate(
                pattern=p,
                calls_per_case=n_calls / max(1, review_count(cases, defenses)),
                input_tokens=tot_in * runs,
                output_tokens=tot_out * runs,
                usd=usd,
                source="heuristic",
            )
        )
    return out


def calibrated(
    records: Sequence[dict[str, Any]],
    n_cases: int,
    patterns: Sequence[str],
    settings: Settings,
    *,
    model: str,
    runs: int,
) -> list[PatternEstimate]:
    """Mean recorded tokens per review, priced at ``model``. Patterns with no
    recorded reviews are skipped (the caller falls back to the heuristic)."""
    price = _price(settings, model)
    by_pattern: dict[str, list[dict[str, Any]]] = defaultdict(list)
    for r in records:
        by_pattern[r["pattern"]].append(r)
    out = []
    for p in patterns:
        recs = by_pattern.get(p)
        if not recs:
            continue
        n = len(recs)
        mean = {
            k: sum(r["usage"].get(k, 0) for r in recs) / n
            for k in (
                "input_tokens",
                "output_tokens",
                "cache_creation_input_tokens",
                "cache_read_input_tokens",
                "llm_calls",
            )
        }
        per_review = cost_usd(
            Usage(
                input_tokens=round(mean["input_tokens"]),
                output_tokens=round(mean["output_tokens"]),
                cache_creation_input_tokens=round(mean["cache_creation_input_tokens"]),
                cache_read_input_tokens=round(mean["cache_read_input_tokens"]),
            ),
            price,
        )
        from_models = ",".join(sorted({r["model"] for r in recs}))
        out.append(
            PatternEstimate(
                pattern=p,
                calls_per_case=mean["llm_calls"],
                input_tokens=round(mean["input_tokens"] * n_cases * runs),
                output_tokens=round(mean["output_tokens"] * n_cases * runs),
                usd={"calibrated": per_review * n_cases * runs},
                source=f"calibrated from {n} reviews on {from_models}",
            )
        )
    return out


def render(estimates: Sequence[PatternEstimate], *, model: str, n_cases: int, runs: int, output_tokens: int) -> str:
    lines = [
        f"Dry-run cost estimate: {model}, {n_cases} reviews per pattern per run x {runs} run(s). "
        "No API calls were made.",
        f"Heuristic rows assume {output_tokens} output tokens per call (thinking included), "
        f"low/mid/high = x{OUTPUT_BAND['low']}/x{OUTPUT_BAND['mid']}/x{OUTPUT_BAND['high']}; "
        f"tool loops assume {AUGMENTED_TURNS} (augmented) and {AGENT_TURNS} (agent) turns; no caching.",
        "",
        f"{'pattern':<15}{'calls/case':>11}{'in tok':>12}{'out tok':>12}   estimate (USD)",
    ]
    total_lo = total_mid = total_hi = 0.0
    for e in estimates:
        if "calibrated" in e.usd:
            x = e.usd["calibrated"]
            cell = f"${x:,.2f}  ({e.source})"
            total_lo, total_mid, total_hi = total_lo + x, total_mid + x, total_hi + x
        else:
            lo, mid, hi = e.usd["low"], e.usd["mid"], e.usd["high"]
            cell = f"${lo:,.2f} / ${mid:,.2f} / ${hi:,.2f}"
            total_lo, total_mid, total_hi = total_lo + lo, total_mid + mid, total_hi + hi
        lines.append(f"{e.pattern:<15}{e.calls_per_case:>11.1f}{e.input_tokens:>12,}{e.output_tokens:>12,}   {cell}")
    lines.append(f"{'TOTAL':<15}{'':>35}   ${total_lo:,.2f} / ${total_mid:,.2f} / ${total_hi:,.2f}")
    return "\n".join(lines)


def total_mid(estimates: Sequence[PatternEstimate]) -> float:
    return sum(e.usd.get("calibrated", e.usd.get("mid", 0.0)) for e in estimates)
