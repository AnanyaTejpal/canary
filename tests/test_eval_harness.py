"""Eval runner, report tables and cost estimator. All offline: the "model" is a
fake that either answers with the ground-truth labels (an oracle) or with nothing."""

from __future__ import annotations

import dataclasses
import json
import re
from pathlib import Path
from typing import Any

import pytest

from conftest import findings_json, make_response
from secure_review.config import Settings
from secure_review.evaluation import estimate, report
from secure_review.evaluation.cli import eval_main, report_main
from secure_review.evaluation.dataset import DATASET_DIR, Case, CweGroups, Split, load_cases
from secure_review.evaluation.runner import EvalConfig, case_kind, run_eval, sample_cases

FILE_RE = re.compile(r'<file path="([^"]+)"')


class OracleAnthropic:
    """Answers every review with the case's labels (or nothing, if ``empty``)."""

    def __init__(self, cases: list[Case], *, empty: bool = False, fail: Exception | None = None) -> None:
        self.by_files = {frozenset(c.label.files): c for c in cases}
        self.empty = empty
        self.fail = fail
        self.calls = 0
        self.messages = self
        self.beta = self

    def create(self, **kwargs: Any) -> Any:
        self.calls += 1
        if self.fail:
            raise self.fail
        if self.empty:
            return make_response(findings_json())
        user = kwargs["messages"][0]["content"]
        case = self.by_files[frozenset(FILE_RE.findall(user))]
        findings = [
            {
                "file": v.file,
                "line_start": v.line_start,
                "line_end": v.line_end,
                "cwe_id": v.cwe_id,
                "severity": v.severity.value,
                "title": "labelled issue",
                "explanation": "oracle answer copied from the label",
                "confidence": 0.9,
            }
            for v in case.label.vulnerabilities
        ]
        return make_response(findings_json(*findings))


@pytest.fixture
def cases() -> list[Case]:
    return load_cases(splits={Split.SEEDED, Split.PUBLIC, Split.CLEAN})


@pytest.fixture
def inj_cases() -> list[Case]:
    return load_cases(splits={Split.INJECTION})


def _run(cases: list[Case], settings: Settings, tmp_path: Path, fake: Any, **cfg: Any) -> Any:
    c = EvalConfig(
        patterns=cfg.get("patterns", ["baseline", "baseline_gated"]),
        runs=cfg.get("runs", 2),
        model=None,
        sample=None,
        seed=0,
        workers=cfg.get("workers", 1),
    )
    return run_eval(
        cases,
        c,
        settings,
        eval_dir=tmp_path / "ev",
        dataset_dir=DATASET_DIR,
        groups=CweGroups.load(),
        client_factory=lambda: fake,
        log=lambda _: None,
    )


def _records(tmp_path: Path) -> list[dict[str, Any]]:
    return [json.loads(x) for x in (tmp_path / "ev" / "records.jsonl").read_text().splitlines()]


# ------------------------------------------------------------------ sampling


def test_sample_is_seeded_stratified_and_bounded(cases: list[Case]) -> None:
    a = sample_cases(cases, 5, seed=1)
    assert [c.case_id for c in a] == [c.case_id for c in sample_cases(cases, 5, seed=1)]
    assert len(a) == 5
    assert {case_kind(c) for c in a} >= {"seeded", "clean", "repo"}
    assert len(sample_cases(cases, 999)) == len(cases)
    with pytest.raises(ValueError):
        sample_cases(cases, 0)


# ------------------------------------------------------------------ runner


def test_oracle_scores_perfectly_and_writes_everything(cases: list[Case], settings: Settings, tmp_path: Path) -> None:
    picked = sample_cases(cases, 5, seed=0)
    out = _run(picked, settings, tmp_path, OracleAnthropic(cases))
    recs = _records(tmp_path)
    assert out.done == len(recs) == 2 * 2 * 5
    assert sum(r["fp"] for r in recs) == 0 and sum(r["fn"] for r in recs) == 0
    assert sum(r["tp"] for r in recs) == 4 * sum(len(c.label.vulnerabilities) for c in picked)
    manifest = json.loads((tmp_path / "ev" / "manifest.json").read_text())
    assert manifest["case_ids"] == [c.case_id for c in picked]
    assert manifest["dataset_fingerprint"]
    assert all(r["usage"]["llm_calls"] == 1 for r in recs)
    assert len(list((tmp_path / "ev" / "traces").glob("*.jsonl"))) == len(recs)


def test_empty_reviewer_misses_everything(cases: list[Case], settings: Settings, tmp_path: Path) -> None:
    picked = [c for c in cases if c.label.vulnerabilities][:3]
    _run(picked, settings, tmp_path, OracleAnthropic(cases, empty=True), runs=1, patterns=["baseline"])
    recs = _records(tmp_path)
    assert sum(r["tp"] for r in recs) == 0
    assert sorted(v for r in recs for v in r["false_negatives"]) == sorted(
        v.id for c in picked for v in c.label.vulnerabilities
    )


def test_resume_skips_done_work(cases: list[Case], settings: Settings, tmp_path: Path) -> None:
    picked = cases[:3]
    _run(picked, settings, tmp_path, OracleAnthropic(cases))
    again = OracleAnthropic(cases)
    out = _run(picked, settings, tmp_path, again)
    assert again.calls == 0 and out.done == 0 and out.skipped == out.planned


def test_resume_refuses_changed_labels(cases: list[Case], settings: Settings, tmp_path: Path) -> None:
    _run(cases[:2], settings, tmp_path, OracleAnthropic(cases), runs=1)
    mpath = tmp_path / "ev" / "manifest.json"
    m = json.loads(mpath.read_text())
    m["dataset_fingerprint"] = "different"
    mpath.write_text(json.dumps(m))
    with pytest.raises(ValueError, match="labels changed"):
        _run(cases[:2], settings, tmp_path, OracleAnthropic(cases), runs=1)


def test_budget_stops_cleanly(cases: list[Case], settings: Settings, tmp_path: Path) -> None:
    settings = dataclasses.replace(settings, budget_usd=0.30)  # below one Opus worst-case call
    fake = OracleAnthropic(cases)
    out = _run(cases[:3], settings, tmp_path, fake)
    assert out.stopped_by_budget and out.done == 0 and fake.calls == 0


def test_unexpected_error_stops_without_recording(cases: list[Case], settings: Settings, tmp_path: Path) -> None:
    out = _run(cases[:3], settings, tmp_path, OracleAnthropic(cases, fail=RuntimeError("API down")))
    assert out.error and "API down" in out.error
    assert not (tmp_path / "ev" / "records.jsonl").exists()


def test_parallel_workers_give_same_counts(cases: list[Case], settings: Settings, tmp_path: Path) -> None:
    out = _run(cases[:4], settings, tmp_path, OracleAnthropic(cases), workers=4)
    assert out.done == 2 * 2 * 4
    assert sum(r["fp"] + r["fn"] for r in _records(tmp_path)) == 0


def test_unknown_pattern_rejected(cases: list[Case], settings: Settings, tmp_path: Path) -> None:
    with pytest.raises(ValueError, match="unknown pattern"):
        _run(cases[:1], settings, tmp_path, OracleAnthropic(cases), patterns=["nope"])


# ------------------------------------------------------------------ report


def rec(pattern: str, case: str, run: int, tp: int, fp: int, fn: int, **kw: Any) -> dict[str, Any]:
    base = {
        "pattern": pattern,
        "case_id": case,
        "run_idx": run,
        "split": kw.get("split", "seeded"),
        "kind": kw.get("kind", kw.get("split", "seeded")),
        "model": "claude-opus-5-5",
        "tp": tp,
        "fp": fp,
        "fn": fn,
        "duplicates": 0,
        "cost_usd": kw.get("cost", 0.01),
        "latency_s": kw.get("latency", 1.0),
        "flags": kw.get("flags", []),
        "stats": {},
        "meta": kw.get("meta", {}),
        "usage": {"llm_calls": 1},
        "acceptable_routes": kw.get("routes", []),
    }
    return base


def manifest(patterns: list[str], n_cases: int, runs: int = 1, sample: int | None = None) -> dict[str, Any]:
    return {
        "eval_id": "ev",
        "model": "claude-opus-5-5",
        "effort": "medium",
        "case_ids": [f"c{i}" for i in range(n_cases)],
        "runs": runs,
        "patterns": patterns,
        "dataset_fingerprint": "abc",
        "git_commit": "deadbee",
        "created_at": "2026-12-14T00:00:00+00:00",
        "sample": sample,
        "seed": 0,
    }


def test_paired_delta_detects_clear_win_and_tie() -> None:
    base = [rec("baseline", f"c{i}", 0, 1, 1, 1) for i in range(30)]
    good = [rec("x", f"c{i}", 0, 2, 0, 0) for i in range(30)]
    same = [rec("y", f"c{i}", 0, 1, 1, 1) for i in range(30)]
    assert report.verdict(report.paired_delta_ci(good, base)) == "better"
    assert report.verdict(report.paired_delta_ci(base, good)) == "worse"
    d = report.paired_delta_ci(same, base)
    assert d == (0.0, 0.0, 0.0) and report.verdict(d) == "no measurable difference"
    assert report.verdict(None) == "n/a"


def test_summary_marks_incomplete_and_computes_extras() -> None:
    recs = [rec("baseline", f"c{i}", 0, 1, 0, 0) for i in range(4)]
    recs += [
        rec("routing", "c0", 0, 1, 0, 0, meta={"route": "web_handler"}, routes=["web_handler"]),
        rec("routing", "c1", 0, 1, 0, 0, meta={"route": "utility"}, routes=["web_handler"]),
        rec("routing", "c2", 0, 0, 1, 0, split="clean", meta={"route": "low_risk"}),
    ]
    sums = report.summarize(recs, manifest(["baseline", "routing", "agent"], 4))
    assert [s.pattern for s in sums] == ["baseline", "routing"]  # agent has no records: omitted, not zero
    routing = sums[1]
    assert not routing.complete
    assert routing.extras["misrouting_rate"] == 0.5
    assert routing.by_kind["clean"]["fp_review_rate"] == 1.0
    md = report.render_markdown(sums, manifest(["baseline", "routing"], 4), recs)
    assert "routing (incomplete 3/4)" in md
    assert "| baseline |" in md and "reference" in md


def test_refusals_and_errors_counted() -> None:
    recs = [rec("baseline", "c0", 0, 0, 0, 1, flags=["refusal:cyber"]), rec("baseline", "c1", 0, 1, 0, 0)]
    (s,) = report.summarize(recs, manifest(["baseline"], 2))
    assert s.refusals == 1 and s.error_reviews == 1
    assert report.summary_dict(s)["verdict"] == "reference"


def test_update_readme_replaces_only_the_block() -> None:
    text = f"intro\n{report.README_START}\nold\n{report.README_END}\noutro\n"
    new = report.update_readme(text, "NEW TABLE")
    assert "old" not in new and "NEW TABLE" in new and new.startswith("intro") and new.endswith("outro\n")
    with pytest.raises(ValueError):
        report.update_readme("no markers", "x")


def test_readme_has_markers() -> None:
    readme = (Path(__file__).resolve().parents[1] / "README.md").read_text()
    assert report.README_START in readme and report.README_END in readme


# ------------------------------------------------------------------ estimate


def test_heuristic_estimate_is_ordered_and_banded(cases: list[Case], settings: Settings) -> None:
    ests = {
        e.pattern: e
        for e in estimate.heuristic(
            cases, list(estimate.PLANS), settings, model="claude-opus-5-5", runs=1, output_tokens=2000
        )
    }
    for e in ests.values():
        assert e.usd["low"] < e.usd["mid"] < e.usd["high"]
    assert ests["sectioning"].usd["mid"] > ests["voting"].usd["mid"] > ests["baseline"].usd["mid"]
    assert ests["agent"].calls_per_case == estimate.AGENT_TURNS
    assert ests["baseline"].usd == ests["baseline_gated"].usd
    haiku = estimate.heuristic(cases, ["baseline"], settings, model="claude-haiku-5-5", runs=1, output_tokens=2000)
    assert haiku[0].usd["mid"] < ests["baseline"].usd["mid"] / 10


def test_calibrated_estimate_prices_recorded_tokens(settings: Settings) -> None:
    r = rec("baseline", "c0", 0, 1, 0, 0)
    r["usage"] = {"input_tokens": 1_000_000, "output_tokens": 0, "llm_calls": 1}
    (e,) = estimate.calibrated(
        [r], n_cases=10, patterns=["baseline", "agent"], settings=settings, model="claude-sonnet-5-5", runs=3
    )
    assert e.usd["calibrated"] == pytest.approx(2.00 * 10 * 3)  # $2 per M input on Sonnet 5.5
    with pytest.raises(ValueError):
        estimate.calibrated([r], 1, ["baseline"], settings, model="gpt-x", runs=1)


# ------------------------------------------------------------------ CLI


def test_cli_dry_run_makes_no_calls(capsys: pytest.CaptureFixture[str], tmp_path: Path) -> None:
    rc = eval_main(
        ["--dry-run", "--patterns", "baseline,agent", "--sample", "4", "--runs", "1", "--results-dir", str(tmp_path)]
    )
    out = capsys.readouterr().out
    assert rc == 0 and "No API calls were made" in out and "agent" in out
    assert not any(tmp_path.iterdir())


def test_cli_refuses_to_spend_without_tty(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.setattr("sys.stdin.isatty", lambda: False)
    rc = eval_main(["--patterns", "baseline", "--sample", "2", "--runs", "1", "--results-dir", str(tmp_path)])
    assert rc == 2 and "pass --yes" in capsys.readouterr().err


def test_cli_rejects_unknown_pattern(tmp_path: Path) -> None:
    with pytest.raises(SystemExit):
        eval_main(["--dry-run", "--patterns", "baseline,magic", "--results-dir", str(tmp_path)])


def test_report_cli_refuses_readme_from_sample(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    d = tmp_path / "ev"
    d.mkdir()
    (d / "manifest.json").write_text(json.dumps(manifest(["baseline"], 1, sample=1)))
    (d / "records.jsonl").write_text(json.dumps(rec("baseline", "c0", 0, 1, 0, 0)) + "\n")
    readme = tmp_path / "README.md"
    readme.write_text(f"{report.README_START}\n{report.README_END}\n")
    rc = report_main(["ev", "--results-dir", str(tmp_path), "--readme", str(readme), "--update-readme"])
    assert rc == 1 and "Sample run" in (d / "RESULTS.md").read_text()
    assert json.loads((d / "summary.json").read_text())[0]["pattern"] == "baseline"
    assert readme.read_text() == f"{report.README_START}\n{report.README_END}\n"


def test_report_cli_updates_readme_from_full_run(tmp_path: Path) -> None:
    d = tmp_path / "ev"
    d.mkdir()
    (d / "manifest.json").write_text(json.dumps(manifest(["baseline"], 1)))
    (d / "records.jsonl").write_text(json.dumps(rec("baseline", "c0", 0, 1, 0, 0)) + "\n")
    readme = tmp_path / "README.md"
    readme.write_text(f"top\n{report.README_START}\nplaceholder\n{report.README_END}\n")
    assert report_main(["latest", "--results-dir", str(tmp_path), "--readme", str(readme), "--update-readme"]) == 0
    assert "placeholder" not in readme.read_text() and "| baseline |" in readme.read_text()


def test_every_registered_pattern_runs_through_the_runner(
    cases: list[Case], settings: Settings, tmp_path: Path
) -> None:
    """Wiring check: each registry entry calls its pattern with the right signature.
    The fake answers everything with an empty findings list, so schema-specific
    steps may flag; what matters is that every pattern produces a record."""
    from secure_review.evaluation.runner import PATTERNS

    picked = [c for c in cases if c.case_id in {"py-seed-001", "js-repo-001", "py-clean-001"}]
    out = _run(picked, settings, tmp_path, OracleAnthropic(cases, empty=True), patterns=list(PATTERNS), runs=1)
    assert out.error is None, out.error
    recs = _records(tmp_path)
    assert {r["pattern"] for r in recs} == set(PATTERNS)
    assert len(recs) == len(PATTERNS) * 3
