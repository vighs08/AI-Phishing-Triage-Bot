from __future__ import annotations

import tomllib
from pathlib import Path

import pytest
from streamlit.testing.v1 import AppTest

from inboxverdict import theme
from inboxverdict.models import format_duration
from inboxverdict.parser.eml import pasted_source
from inboxverdict.pipeline import TriagePipeline
from inboxverdict.store import compute_metrics
from inboxverdict.ui import components as ui

ROOT = Path(__file__).resolve().parent.parent
SAMPLES = ROOT / "samples"


@pytest.fixture
def reports(config):
    pipeline = TriagePipeline(config, use_ai=False, intel_fixtures=SAMPLES / "intel_fixtures.json")
    return [pipeline.triage(p.read_bytes(), p.name) for p in sorted(SAMPLES.glob("*.eml"))]


def test_every_component_renders_for_every_sample(reports):
    for report in reports:
        html = ui.banner(report) + ui.evidence(report) + ui.indicators(report) + ui.response(report)
        assert report.verdict in html
        assert html.count("<div") == html.count("</div>")


def test_sender_text_is_escaped(reports):
    report = reports[0]
    report.email.subject = "<img src=x onerror=alert(1)>"
    report.iocs[0].value = "<script>"
    html = ui.evidence(report) + ui.indicators(report)
    assert "<img" not in html
    assert "<script" not in html


def test_dashboard_summaries(reports):
    metrics = compute_metrics(reports)
    assert "Malicious 2" in ui.verdict_mix(metrics)
    assert "Urgency or pressure" in ui.top_rules(reports)
    assert "No rule has fired" in ui.top_rules([])
    assert len(ui.history_rows(reports)) == 5


def test_durations():
    assert [format_duration(v) for v in (None, 0.011, 4.25)] == ["n/a", "11 ms", "4.2 s"]


def test_report_frame_is_sandboxed():
    frame = ui.sandboxed('<p title="x">hi</p>')
    assert 'sandbox=""' in frame
    assert "<p" not in frame


def test_streamlit_theme_matches_the_design_system():
    config = tomllib.loads((ROOT / ".streamlit" / "config.toml").read_text(encoding="utf-8"))
    applied = config["theme"]
    assert applied["primaryColor"] == theme.DARK["accent"]
    assert applied["backgroundColor"] == theme.DARK["bg"]
    assert applied["secondaryBackgroundColor"] == theme.DARK["surface"]
    assert applied["textColor"] == theme.DARK["text"]
    assert applied["borderColor"] == theme.DARK["border"]
    assert config["server"]["address"] == "localhost"


def open_app(tmp_path, monkeypatch, config_text: str | None = None) -> AppTest:
    target = tmp_path / "config.yaml"
    target.write_text(
        config_text or (ROOT / "config.yaml").read_text(encoding="utf-8"), encoding="utf-8"
    )
    monkeypatch.setenv("INBOXVERDICT_CONFIG", str(target))
    monkeypatch.delenv("ANTHROPIC_API_KEY", raising=False)
    return AppTest.from_file(str(ROOT / "app.py"), default_timeout=30).run()


def page(app: AppTest) -> str:
    return "".join(str(element.proto.body) for element in app.get("html"))


def test_app_triages_a_sample(tmp_path, monkeypatch):
    app = open_app(tmp_path, monkeypatch)
    assert "Paste a suspicious email" in page(app)
    next(b for b in app.button if b.label == "Triage sample").click().run()
    assert not app.exception
    assert "Credential phishing" in page(app)


def paste(app: AppTest, text: str) -> None:
    app.text_area(key="pasted_email").set_value(text)
    next(b for b in app.button if b.label == "Triage email").click().run()
    assert not app.exception


def test_app_triages_a_pasted_email(tmp_path, monkeypatch):
    app = open_app(tmp_path, monkeypatch)
    paste(app, "\n\n" + (SAMPLES / "01_credential_phish.eml").read_text(encoding="utf-8"))
    assert "Credential phishing" in page(app)
    assert "data is simulated" not in page(app)
    assert not app.text_area

    next(b for b in app.button if b.label == "Paste another email").click().run()
    assert app.text_area(key="pasted_email").value == ""


@pytest.mark.parametrize("text", ["", "Dear customer, verify your account.\n\nReceived: today"])
def test_app_refuses_pasted_text_without_headers(tmp_path, monkeypatch, text):
    app = open_app(tmp_path, monkeypatch)
    paste(app, text)
    assert "no email headers" in page(app)
    assert app.text_area(key="pasted_email").value == text  # kept, so it can be corrected

    paste(app, (SAMPLES / "03_ceo_fraud.eml").read_text(encoding="utf-8"))
    assert "Business email compromise" in page(app)
    assert "no email headers" not in page(app)


def test_pasted_email_gets_the_same_result_as_the_file(config):
    pipeline = TriagePipeline(config, use_ai=False)
    for path in sorted(SAMPLES.glob("*.eml")):
        pasted = pipeline.triage(pasted_source(path.read_text(encoding="utf-8")), "pasted.eml")
        original = pipeline.triage(path.read_bytes(), path.name)
        assert pasted.rule == original.rule
        assert pasted.iocs == original.iocs


def test_app_explains_a_broken_config(tmp_path, monkeypatch):
    app = open_app(tmp_path, monkeypatch, "ai: {provider: nonsense}")
    assert not app.exception
    assert "could not start" in page(app)
    assert "ai.provider" in page(app)
