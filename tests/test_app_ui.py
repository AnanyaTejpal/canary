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
    assert radio(at, "Run with").options == ["My own API key"]  # no owner key configured: no demo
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


def test_demo_key_limit_falls_back_gracefully(tmp_path) -> None:
    at = app()
    at.secrets["ANTHROPIC_API_KEY"] = "sk-ant-api03-" + "x" * 40
    at.secrets["DEMO_REVIEWS_PER_SESSION"] = 0
    at.secrets["DEMO_LEDGER_PATH"] = str(tmp_path / "ledger.json")
    at.run()
    assert radio(at, "Run with").value.startswith("Free demo")
    radio(at, "Code for the review").set_value("Sample").run()
    button(at, "Review with Claude").click().run()
    assert not at.exception
    assert any("free AI reviews" in i.value for i in at.info)  # limit message, no API call made
