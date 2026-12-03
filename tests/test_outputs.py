"""CLI, history, PDF, configuration and logging."""

from __future__ import annotations

import json
import logging
import subprocess
from pathlib import Path

import pytest
import yaml

from inboxverdict import cli, theme
from inboxverdict.config import load_config
from inboxverdict.errors import ConfigError, PDFExportError
from inboxverdict.log import JsonFormatter
from inboxverdict.pipeline import TriagePipeline
from inboxverdict.report import pdf, render_html, write_reports
from inboxverdict.store import History, compute_metrics

ROOT = Path(__file__).resolve().parent.parent
SAMPLES = ROOT / "samples"


@pytest.fixture
def workspace(tmp_path, monkeypatch) -> Path:
    """A config in a temp folder, so the CLI never touches the real data folder."""
    for variable in (
        "ANTHROPIC_API_KEY",
        "VIRUSTOTAL_API_KEY",
        "ABUSEIPDB_API_KEY",
        "URLHAUS_AUTH_KEY",
    ):
        monkeypatch.delenv(variable, raising=False)
    target = tmp_path / "config.yaml"
    target.write_text((ROOT / "config.yaml").read_text(encoding="utf-8"), encoding="utf-8")
    monkeypatch.setenv("INBOXVERDICT_CONFIG", str(target))
    monkeypatch.chdir(ROOT)
    return tmp_path


def make_report(config, name="01_credential_phish"):
    pipeline = TriagePipeline(config, use_ai=False, intel_fixtures=SAMPLES / "intel_fixtures.json")
    return pipeline.triage((SAMPLES / f"{name}.eml").read_bytes(), f"{name}.eml")


def test_cli_writes_reports_and_history(workspace, capsys):
    out = workspace / "out"
    code = cli.main(
        [str(SAMPLES), "--demo-intel", "--no-ai", "--report", str(out), "--format", "html,md,json"]
    )
    assert code == 0
    assert len(list(out.iterdir())) == 15
    assert "MALICIOUS" in capsys.readouterr().out
    assert len(History(workspace / "data" / "history.db").recent()) == 5


def test_cli_json_is_machine_readable(workspace, capsys):
    sample = str(SAMPLES / "03_ceo_fraud.eml")
    assert cli.main([sample, "--json", "--no-ai", "--no-history"]) == 0
    assert json.loads(capsys.readouterr().out)["category"] == "Business email compromise"


def test_cli_continues_after_a_bad_file(workspace, capsys):
    bad = workspace / "bad.eml"
    bad.write_text("not an email")
    code = cli.main([str(bad), str(SAMPLES / "04_clean_newsletter.eml"), "--no-ai"])
    captured = capsys.readouterr()
    assert code == 1
    assert "does not look like an email" in captured.err
    assert "CLEAN" in captured.out


@pytest.mark.parametrize(
    "arguments", [["samples", "--format", "docx"], ["docs"], ["samples", "--config", "nope.yaml"]]
)
def test_cli_usage_errors(workspace, arguments):
    assert cli.main([*arguments, "--no-ai"]) == 2


def test_cli_missing_file(workspace, capsys):
    assert cli.main(["missing.eml"]) == 1
    assert "Cannot read" in capsys.readouterr().err


def test_cli_survives_missing_browser(workspace, capsys, monkeypatch):
    monkeypatch.setattr(pdf, "find_browser", lambda configured="": None)
    out = workspace / "out"
    sample = str(SAMPLES / "04_clean_newsletter.eml")
    assert cli.main([sample, "--no-ai", "--report", str(out)]) == 0
    assert "PDF export needs" in capsys.readouterr().err
    assert (out / "04_clean_newsletter.html").exists()


def test_history_metrics(config):
    history = History(config.storage.history_path)
    assert compute_metrics(history.recent()).mean_triage_seconds is None
    for path in SAMPLES.glob("*.eml"):
        history.save(make_report(config, path.stem))
    history.save(make_report(config))  # same email again: replaces, does not duplicate
    metrics = compute_metrics(history.recent())
    assert (metrics.processed, metrics.malicious, metrics.suspicious, metrics.clean) == (5, 2, 1, 2)
    assert metrics.iocs_to_block > 0
    history.clear()
    assert history.recent() == []


@pytest.mark.skipif(pdf.find_browser() is None, reason="needs Chrome, Chromium or Edge")
@pytest.mark.parametrize("path", sorted(SAMPLES.glob("*.eml")), ids=lambda p: p.stem)
def test_pdf_is_one_page(config, tmp_path, path):
    from pypdf import PdfReader

    (written,) = write_reports(make_report(config, path.stem), tmp_path, ["pdf"])
    assert len(PdfReader(written).pages) == 1


def test_pdf_failure_is_friendly(monkeypatch):
    def fail(*args, **kwargs):
        raise subprocess.TimeoutExpired("chrome", 60)

    monkeypatch.setattr(pdf, "find_browser", lambda configured="": "chrome")
    monkeypatch.setattr(subprocess, "run", fail)
    with pytest.raises(PDFExportError, match="could not print"):
        pdf.render_pdf("<html></html>")


def test_configured_browser_must_exist(tmp_path):
    assert pdf.find_browser(str(tmp_path / "nope.exe")) is None


def test_report_makes_no_external_requests(config):
    html = render_html(make_report(config))
    assert "src=" not in html
    assert "http://" not in html.replace("http-equiv", "")


@pytest.mark.parametrize(
    ("text", "message"),
    [("a: [", "not valid YAML"), ("scoring: {malicious_threshold: 900}", "malicious_threshold")],
)
def test_bad_config_names_the_problem(tmp_path, text, message):
    path = tmp_path / "config.yaml"
    path.write_text(text)
    with pytest.raises(ConfigError, match=message):
        load_config(path)


def test_secrets_come_from_env_file_and_stay_masked(workspace):
    (workspace / ".env").write_text("VIRUSTOTAL_API_KEY=super-secret\nABUSEIPDB_API_KEY=\n")
    config = load_config(workspace / "config.yaml")
    assert config.secrets.virustotal is not None
    assert config.secrets.abuseipdb is None
    assert "super-secret" not in repr(config)
    assert "super-secret" not in config.model_dump_json()


def test_default_model_is_haiku_and_is_priced():
    ai = yaml.safe_load((ROOT / "config.yaml").read_text(encoding="utf-8"))["ai"]
    assert ai["model"] == "claude-haiku-5-5"
    assert {"claude-haiku-5-5", "claude-opus-5-5"} <= set(ai["pricing"])


def test_logs_are_json_with_extra_fields():
    record = logging.makeLogRecord({"msg": "event", "levelname": "INFO", "verdict": "Clean"})
    line = json.loads(JsonFormatter().format(record))
    assert (line["event"], line["verdict"]) == ("event", "Clean")


def test_print_and_dark_themes_define_the_same_tokens():
    assert theme.DARK.keys() == theme.PRINT.keys()
