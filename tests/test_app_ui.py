# ruff: noqa: E501
"""Smoke tests of the Streamlit page itself (skipped when streamlit isn't installed). No network."""

from __future__ import annotations

from pathlib import Path

import pytest

pytest.importorskip("streamlit")
pytest.importorskip("bandit")
from streamlit.testing.v1 import AppTest

APP = str(Path(__file__).resolve().parents[1] / "streamlit_app.py")


def app() -> AppTest:
    return AppTest.from_file(APP, default_timeout=90)


def radio(at: AppTest, label: str):
    return next(r for r in at.radio if r.label == label)


def button(at: AppTest, label: str):
    return next(b for b in at.button if b.label == label)


def test_app_renders_without_any_key() -> None:
    at = app().run()
    assert not at.exception
    assert [t.label for t in at.tabs][:3] == ["🔎 Scan", "🤖 AI review", "🛡️ Attack lab"]
    assert button(at, "Review with Claude").disabled


def test_paste_scan_shows_finding_with_fix() -> None:
    at = app().run()
    radio(at, "Code source").set_value("Paste").run()
    code = 'from flask import request\ndef s(db):\n    q = request.args["q"]\n    return db.execute(f"SELECT * FROM t WHERE a = \'{q}\'")\n'
    next(t for t in at.text_area if t.label == "Code").set_value(code).run()
    button(at, "Scan code").click().run()
    assert not at.exception
    html = " ".join(m.value for m in at.markdown)
    assert "SQL built from request data" in html and "CWE-89" in html and "Fix" in html


def test_sample_scan_and_history() -> None:
    at = app().run()
    radio(at, "Code source").set_value("Sample").run()
    button(at, "Scan sample").click().run()
    assert not at.exception
    assert any(b.label.startswith("Python: report filter") for b in at.button)  # history entry in the sidebar


def test_attack_lab_free_injection_scan() -> None:
    at = app().run()
    button(at, "Scan for injections (free)").click().run()
    assert not at.exception
    assert any("suspicious line" in m.value for m in at.markdown)


def test_bad_share_link_is_an_error_not_a_crash() -> None:
    at = app()
    at.query_params["repo"] = "https://evil.example/x/y"
    at.run()
    assert not at.exception
    assert any("Shared link" in e.value for e in at.error)


def test_first_visit_lands_on_real_results() -> None:
    at = app().run()
    html = " ".join(m.value for m in at.markdown)
    assert "Results · example: Vulnerable Flask app" in html
    assert "SQL built from request data" in html and "Shell command with shell=True" in html


def test_one_click_examples_including_the_clean_one() -> None:
    at = app().run()
    button(at, "Vulnerable Express app").click().run()
    assert not at.exception
    assert "NoSQL" in " ".join(m.value for m in at.markdown) or any("MongoDB" in m.value for m in at.markdown)
    button(at, "Safe code that looks risky").click().run()
    assert any("No findings" in m.value for m in at.markdown)


def test_app_never_reads_a_key_from_secrets() -> None:
    at = app()
    at.secrets["ANTHROPIC_API_KEY"] = "sk-ant-api03-" + "x" * 40
    at.run()
    assert button(at, "Review with Claude").disabled  # only a key typed by the visitor enables it
