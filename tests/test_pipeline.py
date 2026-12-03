from __future__ import annotations

import json
import re
from email.message import EmailMessage
from pathlib import Path

import pytest

from inboxverdict.ai import AIAnalyst
from inboxverdict.ai.base import Assessment, Completion, TechniqueMapping
from inboxverdict.decision import decide
from inboxverdict.errors import AIProviderError, EmailParseError
from inboxverdict.heuristics import engine
from inboxverdict.models import AIUsage, AIVerdict, RuleVerdict, Verdict
from inboxverdict.pipeline import TriagePipeline
from inboxverdict.report import render_html, render_json, render_markdown

ROOT = Path(__file__).resolve().parent.parent
SAMPLES = ROOT / "samples"
FIXTURES = SAMPLES / "intel_fixtures.json"


class FakeProvider:
    name = "fake"

    def __init__(self, verdict: str = "Malicious", confidence: int = 90, error: str = "") -> None:
        self.verdict, self.confidence, self.error = verdict, confidence, error

    def assess(self, system: str, findings: str) -> Completion:
        if self.error:
            raise AIProviderError(self.error)
        assessment = Assessment(
            verdict=self.verdict,
            confidence=self.confidence,
            executive_summary="AI summary.",
            explanation="AI explanation.",
            techniques=[TechniqueMapping(id="T1657", rationale="AI rationale")],
            recommended_actions=["AI action"],
        )
        return Completion(assessment, "fake-model", 100, 50)


def triage(config, name: str, provider: FakeProvider | None = None):
    pipeline = TriagePipeline(
        config,
        use_ai=provider is not None,
        intel_fixtures=FIXTURES,
        analyst=AIAnalyst(config, provider) if provider else None,
    )
    return pipeline.triage((SAMPLES / f"{name}.eml").read_bytes(), f"{name}.eml")


def rule(verdict: Verdict) -> RuleVerdict:
    return RuleVerdict(score=50, verdict=verdict, heuristic_points=50, intel_points=0)


def ai(verdict: Verdict, confidence: int = 90) -> AIVerdict:
    return AIVerdict(
        verdict=verdict,
        confidence=confidence,
        executive_summary="",
        explanation="",
        usage=AIUsage(provider="", model="", input_tokens=0, output_tokens=0, latency_seconds=0),
    )


M, S, C = Verdict.MALICIOUS, Verdict.SUSPICIOUS, Verdict.CLEAN


@pytest.mark.parametrize(
    ("rules", "model", "confidence", "final", "review"),
    [
        (M, M, 90, M, False),
        (C, C, 90, C, False),
        (S, M, 90, M, True),
        (C, M, 90, M, True),
        (M, C, 100, M, True),  # a sender cannot talk the AI into clearing this
        (S, C, 95, C, True),
        (S, C, 60, S, True),
    ],
)
def test_decision_table(rules, model, confidence, final, review):
    decision = decide(rule(rules), ai(model, confidence), 80)
    assert (decision.verdict, decision.needs_review) == (final, review)


def test_without_ai_the_rules_decide():
    assert decide(rule(S), None, 80).verdict is S


def test_ai_raises_ceo_fraud_to_malicious(config):
    report = triage(config, "03_ceo_fraud", FakeProvider("Malicious"))
    assert report.rule.verdict is S
    assert report.verdict is M
    assert report.needs_review
    assert report.recommended_actions == ["AI action"]
    assert {"T1657", "T1684.001"} <= {t.id for t in report.techniques}
    assert any("executive-desk" in ioc.value for ioc in report.blocked_candidates)


def test_overruled_ai_prose_is_not_published(config):
    report = triage(config, "01_credential_phish", FakeProvider("Clean", 100))
    assert report.verdict is M
    assert report.executive_summary != "AI summary."
    assert report.ai is not None


def test_ai_failure_falls_back_to_rules(config):
    report = triage(config, "01_credential_phish", FakeProvider(error="Request timed out"))
    assert report.verdict is M
    assert report.ai_status == "Unavailable: Request timed out"


@pytest.mark.parametrize("name", ["04_clean_newsletter", "05_clean_internal"])
def test_clean_mail_recommends_no_blocks(config, name):
    report = triage(config, name)
    assert report.verdict is C
    assert report.blocked_candidates == []
    assert report.techniques == []


def test_own_domain_is_never_an_ioc(config):
    report = triage(config, "05_clean_internal")
    assert not any("brightfen" in ioc.value for ioc in report.iocs)


def test_rule_count_matches_the_source():
    source = Path(engine.__file__).read_text(encoding="utf-8")
    assert len(set(re.findall(r'"(IV-[A-Z]+-\d+)"', source))) == engine.RULE_COUNT


@pytest.mark.parametrize("path", sorted(SAMPLES.glob("*.eml")), ids=lambda p: p.stem)
def test_no_output_contains_a_live_indicator(config, path):
    report = triage(config, path.stem)
    live = re.compile(r"https?://[\w-]+\.|[\w-]+@[\w-]+\.|[\w-]\.(?:test|example)\b")
    for text in (render_json(report), render_markdown(report), render_html(report)):
        # The CSS and embedded font are ours, not output from the email.
        body = re.sub(r"<style>.*?</style>", "", text, flags=re.S)
        assert live.findall(body) == []


def hostile_report(config):
    mail = EmailMessage()
    mail["From"] = '"<script>alert(1)</script>" <x@evil.test>'
    mail["Subject"] = "a|b <img src=x onerror=alert(1)> [click](http://evil.test) \x1b[31mred"
    mail.set_content("hello")
    mail.add_attachment(b"x", maintype="a", subtype="b", filename="inv‮fdp.exe")
    return TriagePipeline(config, use_ai=False).triage(mail.as_bytes(), "hostile.eml")


def test_sender_text_cannot_inject_html(config):
    html = render_html(hostile_report(config))
    assert "<script" not in html
    assert "<img" not in html
    assert "default-src 'none'" in html


def test_sender_text_cannot_inject_markdown(config):
    markdown = render_markdown(hostile_report(config))
    assert "[click](" not in markdown
    assert "a\\|b" in markdown


def test_control_and_bidi_characters_are_removed(config):
    body = hostile_report(config).model_dump_json()
    assert "\\u001b" not in body
    assert "‮" not in body


def test_json_is_complete_and_hides_internal_fields(config):
    body = json.loads(render_json(triage(config, "01_credential_phish")))
    assert body["verdict"] == "Malicious"
    assert body["simulated_intel"] is True
    assert "implicated" not in body["heuristics"][0]


def test_only_simulated_reports_are_marked_clear(config):
    assert triage(config, "04_clean_newsletter").tlp == "TLP:CLEAR"
    assert hostile_report(config).tlp == "TLP:AMBER"


def test_progress_is_reported(config):
    steps: list[str] = []
    raw = (SAMPLES / "04_clean_newsletter.eml").read_bytes()
    TriagePipeline(config, use_ai=False).triage(raw, "x.eml", steps.append)
    assert len(steps) == 4


def test_garbage_input_raises_a_friendly_error(config):
    with pytest.raises(EmailParseError):
        TriagePipeline(config).triage(b"garbage", "x.eml")
