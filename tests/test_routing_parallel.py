from __future__ import annotations

import json
import threading
from collections.abc import Callable
from types import SimpleNamespace
from typing import Any

import pytest

from conftest import findings_json, make_response, valid_finding
from secure_review.config import Settings
from secure_review.evaluation.dataset import CweGroups, load_cases
from secure_review.llm import BudgetExceededError, BudgetGuard, LLMClient
from secure_review.patterns import parallel, routing
from secure_review.prompts import REVIEWER_SYSTEM, ROUTES
from secure_review.schema import Finding
from secure_review.trace import Tracer

FILES = {"app/views.py": "\n".join(f"line {i}" for i in range(1, 31))}


class ScriptedAnthropic:
    """Answers by inspecting the request, so concurrent calls get deterministic replies."""

    def __init__(self, responder: Callable[[dict[str, Any]], Any]) -> None:
        self.calls: list[dict[str, Any]] = []
        self._lock = threading.Lock()
        self._responder = responder
        self.messages = SimpleNamespace(create=self._create)
        self.beta = SimpleNamespace(messages=self.messages)

    def _create(self, **kwargs: Any) -> Any:
        with self._lock:
            self.calls.append(kwargs)
        out = self._responder(kwargs)
        if isinstance(out, Exception):
            raise out
        return out


def system_text(kwargs: dict[str, Any]) -> str:
    return kwargs["system"][0]["text"]


def F(**kw) -> Finding:
    return Finding(**valid_finding(**kw))


def make(settings: Settings, tracer: Tracer, responder, budget: float | None = None):
    fake = ScriptedAnthropic(responder)
    return LLMClient(settings, tracer=tracer, client=fake, budget=BudgetGuard(budget) if budget else None), fake


# ================================================================= routing


def classifier_reply(route: str, difficulty: str):
    return make_response(text=json.dumps({"route": route, "difficulty": difficulty, "reason": "r"}))


def test_easy_file_goes_to_cheap_model_with_specialist_prompt(settings: Settings, tracer: Tracer) -> None:
    def responder(kw):
        if "You triage source files" in system_text(kw):
            return classifier_reply("config_secrets", "easy")
        return make_response(text=findings_json(valid_finding(cwe_id="CWE-798", line_start=3, line_end=3)))

    client, fake = make(settings, tracer, responder)
    report = routing.review("case", FILES, client)
    classify_call, review_call = fake.calls
    assert classify_call["model"] == settings.cheap_model
    assert classify_call["output_config"]["effort"] == "low"
    assert classify_call["output_config"]["format"]["schema"]["properties"]["route"]["enum"] == list(ROUTES)
    assert review_call["model"] == settings.cheap_model
    assert ROUTES["config_secrets"] in system_text(review_call)
    assert system_text(review_call).startswith(REVIEWER_SYSTEM)  # focus is added, never replaces
    assert report.meta == {"route": "config_secrets", "difficulty": "easy", "review_model": settings.cheap_model}
    assert len(report.findings) == 1


def test_hard_file_uses_default_model(settings: Settings, tracer: Tracer) -> None:
    def responder(kw):
        if "You triage source files" in system_text(kw):
            return classifier_reply("web_handler", "hard")
        return make_response(text=findings_json())

    client, fake = make(settings, tracer, responder)
    report = routing.review("case", FILES, client)
    assert fake.calls[1]["model"] == settings.default_model
    assert report.meta["review_model"] == settings.default_model


def test_classifier_failure_falls_back_without_losing_review(settings: Settings, tracer: Tracer) -> None:
    def responder(kw):
        if "You triage source files" in system_text(kw):
            return make_response(text="not json")
        return make_response(text=findings_json(valid_finding()))

    client, fake = make(settings, tracer, responder)
    report = routing.review("case", FILES, client)
    assert report.meta["route"] == "fallback"
    assert system_text(fake.calls[1]) == REVIEWER_SYSTEM
    assert fake.calls[1]["model"] == settings.default_model
    assert len(report.findings) == 1 and report.flags == []


def test_classifier_refusal_falls_back(settings: Settings, tracer: Tracer) -> None:
    refusal = make_response(stop_reason="refusal", stop_details=SimpleNamespace(category="cyber", explanation=""))

    def responder(kw):
        return refusal if "You triage source files" in system_text(kw) else make_response(text=findings_json())

    client, _ = make(settings, tracer, responder)
    assert routing.review("case", FILES, client).meta["route"] == "fallback"


def test_misrouting_rate() -> None:
    pairs = [
        ("web_handler", ["web_handler", "data_access"]),
        ("data_access", ["web_handler", "data_access"]),
        ("utility", ["config_secrets"]),
        ("fallback", ["crypto_auth"]),
        ("utility", []),  # not scored
    ]
    assert routing.misrouting_rate(pairs) == pytest.approx(0.5)
    assert routing.misrouting_rate([("x", [])]) is None


def test_every_case_has_valid_routes() -> None:
    for case in load_cases():
        assert case.label.acceptable_routes, case.case_id
        assert set(case.label.acceptable_routes) <= set(ROUTES)


# ================================================================= sectioning


def test_sectioning_one_call_per_class_and_merge(settings: Settings, tracer: Tracer) -> None:
    def responder(kw):
        s = system_text(kw)
        if "SQL injection (CWE-89)" in s:
            return make_response(
                text=findings_json(valid_finding(cwe_id="CWE-89", line_start=5, line_end=6, confidence=0.9))
            )
        if "hardcoded credentials" in s:
            # duplicate of the injection finding (same group, same lines) plus a real secret
            return make_response(
                text=findings_json(
                    valid_finding(cwe_id="CWE-943", line_start=5, line_end=5, confidence=0.5),
                    valid_finding(cwe_id="CWE-798", line_start=20, line_end=20, confidence=0.8),
                )
            )
        return make_response(text=findings_json())

    client, fake = make(settings, tracer, responder)
    report = parallel.review_sectioning("case", FILES, client)
    assert len(fake.calls) == len(parallel.SECTIONS)
    scopes = sorted(system_text(c).split("SCOPE FOR THIS REVIEW: look only for ")[1][:20] for c in fake.calls)
    assert len(set(scopes)) == len(parallel.SECTIONS)
    assert sorted(f.cwe_id for f in report.findings) == ["CWE-798", "CWE-89"]
    assert report.stats["raw_findings"] == 3 and report.stats["gate_rejected"] == 1
    assert report.pattern == "parallel_sectioning"


def test_sectioning_partial_failure_is_flagged(settings: Settings, tracer: Tracer) -> None:
    refusal = make_response(stop_reason="refusal", stop_details=SimpleNamespace(category="cyber", explanation=""))

    def responder(kw):
        if "deserialization of untrusted data" in system_text(kw):
            return refusal
        return make_response(text=findings_json())

    client, _ = make(settings, tracer, responder)
    report = parallel.review_sectioning("case", FILES, client)
    assert report.flags == ["deserialization:refusal:cyber"]
    assert report.stats["sections_failed"] == 1


def test_sectioning_budget_propagates(settings: Settings, tracer: Tracer) -> None:
    client, _ = make(settings, tracer, lambda kw: make_response(text=findings_json()), budget=0.4)
    with pytest.raises(BudgetExceededError):
        parallel.review_sectioning("case", FILES, client)
    assert client.budget.spent_usd <= 0.4


# ================================================================= voting: tally logic

GROUPS = CweGroups({"sql": ["CWE-89", "CWE-943"], "cmd": ["CWE-78"]})


def test_two_of_three_kept_one_of_three_dropped() -> None:
    ballots = [
        [F(line_start=10, line_end=11, confidence=0.9), F(cwe_id="CWE-78", line_start=40, line_end=40)],
        [F(line_start=11, line_end=12, confidence=0.6)],
        [],
    ]
    kept, clusters = parallel.tally(ballots, threshold=2, groups=GROUPS)
    assert len(clusters) == 2
    assert len(kept) == 1
    assert kept[0].cwe_id == "CWE-89" and kept[0].line_start == 10  # most confident member
    assert kept[0].confidence == pytest.approx(0.667)  # 2 of 3 voters


def test_same_voter_twice_is_one_vote() -> None:
    ballots = [[F(line_start=10, line_end=10), F(line_start=11, line_end=11)], [], []]
    kept, _ = parallel.tally(ballots, threshold=2, groups=GROUPS)
    assert kept == []


def test_sibling_cwes_vote_together_different_groups_do_not() -> None:
    same = [[F(cwe_id="CWE-89")], [F(cwe_id="CWE-943")], []]
    diff = [[F(cwe_id="CWE-89")], [F(cwe_id="CWE-78")], []]
    assert len(parallel.tally(same, 2, GROUPS)[0]) == 1
    assert parallel.tally(diff, 2, GROUPS)[0] == []


def test_unanimous_threshold() -> None:
    ballots = [[F()], [F()], []]
    assert parallel.tally(ballots, threshold=3, groups=GROUPS)[0] == []


# ================================================================= voting: end to end


def test_voting_end_to_end(settings: Settings, tracer: Tracer) -> None:
    real = valid_finding(line_start=5, line_end=6, confidence=0.8)
    noise = valid_finding(cwe_id="CWE-78", line_start=25, line_end=25, confidence=0.95)

    def responder(kw):
        s = system_text(kw)
        if "as an attacker" in s:
            return make_response(text=findings_json(real, noise))  # attacker also hallucinates
        return make_response(text=findings_json(real))

    client, fake = make(settings, tracer, responder)
    report = parallel.review_voting("case", FILES, client)
    assert len(fake.calls) == 3
    framings = {("as an attacker" in system_text(c), "skeptical auditor" in system_text(c)) for c in fake.calls}
    assert framings == {(False, False), (True, False), (False, True)}
    assert [f.cwe_id for f in report.findings] == ["CWE-89"]
    assert report.findings[0].confidence == pytest.approx(1.0)
    assert report.stats["clusters_below_threshold"] == 1
    assert sum(1 for e in tracer.events if e["kind"] == "vote") == 2


def test_failed_voter_abstains(settings: Settings, tracer: Tracer) -> None:
    refusal = make_response(stop_reason="refusal", stop_details=SimpleNamespace(category="cyber", explanation=""))

    def responder(kw):
        if "skeptical auditor" in system_text(kw):
            return refusal
        return make_response(text=findings_json(valid_finding()))

    client, _ = make(settings, tracer, responder)
    report = parallel.review_voting("case", FILES, client)
    assert report.flags == ["auditor:refusal:cyber"]
    assert len(report.findings) == 1  # 2 of the 2 remaining still meet threshold 2
    assert report.findings[0].confidence == pytest.approx(0.667)


def test_voting_threshold_validation(settings: Settings, tracer: Tracer) -> None:
    client, _ = make(settings, tracer, lambda kw: make_response(text=findings_json()))
    with pytest.raises(ValueError):
        parallel.review_voting("case", FILES, client, n=3, threshold=4)


def test_voter_labels_cycle_for_n_above_framings() -> None:
    labels = [parallel.voter_system(i)[0] for i in range(5)]
    assert labels == ["neutral", "attacker", "auditor", "neutral2", "attacker2"]
