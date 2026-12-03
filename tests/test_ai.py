from __future__ import annotations

import json

import anthropic
import httpx
import httpx2
import pytest
from pydantic import SecretStr

from inboxverdict.ai import AIAnalyst
from inboxverdict.ai.anthropic_provider import AnthropicProvider
from inboxverdict.ai.openai_provider import OpenAICompatibleProvider
from inboxverdict.ai.prompt import build_findings
from inboxverdict.ai.service import NOT_CONFIGURED, build_provider, cost_usd
from inboxverdict.heuristics import run_heuristics
from inboxverdict.models import Verdict

ANSWER = {
    "verdict": "Malicious",
    "confidence": 130,
    "executive_summary": "A fake bank email.",
    "explanation": "The link opens https://signin.qui11haven.test/verify instead of the bank.",
    "techniques": [
        {"id": "T1566.002", "rationale": "Deceptive link to qui11haven.test"},
        {"id": "T9999", "rationale": "invented"},
    ],
    "recommended_actions": ["Block qui11haven.test"],
}


def anthropic_response(text: str = json.dumps(ANSWER), stop_reason: str = "end_turn") -> dict:
    return {
        "id": "msg_1",
        "type": "message",
        "role": "assistant",
        "model": "claude-haiku-5-5",
        "content": [{"type": "text", "text": text}] if text else [],
        "stop_reason": stop_reason,
        "stop_sequence": None,
        "usage": {"input_tokens": 2000, "output_tokens": 600},
    }


def anthropic_provider(config, handler) -> AnthropicProvider:
    client = anthropic.Anthropic(
        api_key="test",
        max_retries=0,
        http_client=httpx2.Client(transport=httpx2.MockTransport(handler)),
    )
    return AnthropicProvider(config.ai, "test", client)


def test_anthropic_verdict_is_validated_defanged_and_priced(config, sample):
    sent: list[dict] = []

    def handler(request):
        sent.append(json.loads(request.content))
        return httpx2.Response(200, json=anthropic_response())

    mail = sample("01_credential_phish")
    analyst = AIAnalyst(config, anthropic_provider(config, handler))
    verdict, status = analyst.assess(mail, run_heuristics(mail, config), [])

    assert status == "Completed"
    assert verdict is not None
    assert verdict.verdict is Verdict.MALICIOUS
    assert verdict.confidence == 100
    assert [t.id for t in verdict.techniques] == ["T1566.002"]
    assert "qui11haven.test" not in verdict.model_dump_json()
    assert verdict.usage.cost_usd == pytest.approx(2000 * 0.10e-6 + 600 * 0.50e-6)

    assert sent[0]["model"] == "claude-haiku-5-5"
    assert sent[0]["output_config"]["effort"] == "medium"
    assert sent[0]["output_config"]["format"]["type"] == "json_schema"


@pytest.mark.parametrize(
    ("status", "message"),
    [(401, "API key rejected"), (404, "not found"), (429, "Rate limit"), (500, "HTTP 500")],
)
def test_anthropic_http_errors_become_a_status(config, sample, status, message):
    body = {"type": "error", "error": {"type": "x", "message": "secret detail"}}
    provider = anthropic_provider(config, lambda r: httpx2.Response(status, json=body))
    verdict, text = AIAnalyst(config, provider).assess(sample("04_clean_newsletter"), [], [])
    assert verdict is None
    assert message in text
    assert "secret detail" not in text


@pytest.mark.parametrize(
    ("body", "message"),
    [
        (anthropic_response("", "refusal"), "declined"),
        (anthropic_response("", "max_tokens"), "stop reason: max_tokens"),
        (anthropic_response('{"verdict": "Mal', "max_tokens"), "expected format"),
    ],
)
def test_unusable_answers_fall_back(config, sample, body, message):
    provider = anthropic_provider(config, lambda r: httpx2.Response(200, json=body))
    verdict, text = AIAnalyst(config, provider).assess(sample("04_clean_newsletter"), [], [])
    assert verdict is None
    assert message in text


def test_anthropic_connection_failures(config, sample):
    def offline(request):
        raise httpx2.ConnectError("offline")

    provider = anthropic_provider(config, offline)
    _, text = AIAnalyst(config, provider).assess(sample("04_clean_newsletter"), [], [])
    assert "Could not reach" in text


def openai_provider(config, handler) -> OpenAICompatibleProvider:
    return OpenAICompatibleProvider(config.ai, "k", httpx.MockTransport(handler))


def test_openai_compatible_verdict(config, sample):
    body = {
        "model": "local",
        "choices": [{"message": {"content": json.dumps(ANSWER)}}],
        "usage": {"prompt_tokens": 10, "completion_tokens": 5},
    }
    config.ai.model = "local"
    provider = openai_provider(config, lambda r: httpx.Response(200, json=body))
    verdict, _ = AIAnalyst(config, provider).assess(sample("01_credential_phish"), [], [])
    assert verdict is not None
    assert verdict.usage.input_tokens == 10
    assert verdict.usage.cost_usd is None


@pytest.mark.parametrize(
    ("response", "message"),
    [
        (httpx.Response(500), "HTTP 500"),
        (httpx.Response(200, json={}), "expected format"),
        (httpx.Response(200, text="<html>"), "expected format"),
    ],
)
def test_openai_compatible_errors(config, sample, response, message):
    provider = openai_provider(config, lambda r: response)
    _, text = AIAnalyst(config, provider).assess(sample("04_clean_newsletter"), [], [])
    assert message in text


def test_provider_selection(config):
    assert build_provider(config) is None
    config.secrets.anthropic = SecretStr("k")
    assert isinstance(build_provider(config), AnthropicProvider)
    config.ai.provider = "openai_compatible"
    assert build_provider(config) is None
    config.ai.base_url = "http://localhost:11434/v1"
    assert isinstance(build_provider(config), OpenAICompatibleProvider)


def test_without_a_key_the_status_says_so(config, sample):
    assert AIAnalyst(config).assess(sample("03_ceo_fraud"), [], []) == (None, NOT_CONFIGURED)


def test_findings_exclude_body_recipient_and_live_links(config, sample):
    mail = sample("01_credential_phish")
    mail.subject = "Notice for priya.nair@brightfen.example"
    findings = build_findings(mail, run_heuristics(mail, config), [], [])
    assert "Dear customer" not in findings
    assert "priya.nair" not in findings
    assert "https://" not in findings
    assert "qui11haven.test" not in findings


def test_opus_costs_more_than_haiku(config):
    haiku = cost_usd(config.ai, 1000, 1000)
    config.ai.model = "claude-opus-5-5"
    opus = cost_usd(config.ai, 1000, 1000)
    assert haiku is not None
    assert opus == pytest.approx(haiku * 40)
