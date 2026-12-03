"""Ask the configured provider for a verdict and make its answer safe to publish."""

from __future__ import annotations

import logging
import time
from collections.abc import Sequence

from inboxverdict.ai.anthropic_provider import AnthropicProvider
from inboxverdict.ai.base import AIProvider, Completion
from inboxverdict.ai.openai_provider import OpenAICompatibleProvider
from inboxverdict.ai.prompt import SYSTEM_PROMPT, build_findings
from inboxverdict.attack import technique
from inboxverdict.config import AIConfig, AppConfig
from inboxverdict.errors import AIProviderError
from inboxverdict.models import (
    AIUsage,
    AIVerdict,
    HeuristicHit,
    IntelResult,
    ParsedEmail,
    Verdict,
)
from inboxverdict.parser.indicators import defang_text

logger = logging.getLogger(__name__)

NOT_CONFIGURED = "Not configured (no API key)"


def build_provider(config: AppConfig) -> AIProvider | None:
    """Create the configured provider, or None if it has no credentials."""
    secrets = config.secrets
    if config.ai.provider == "anthropic":
        if secrets.anthropic is None:
            return None
        return AnthropicProvider(config.ai, secrets.anthropic.get_secret_value())
    key = secrets.openai.get_secret_value() if secrets.openai else None
    if key is None and "api.openai.com" in config.ai.base_url:
        return None
    return OpenAICompatibleProvider(config.ai, key)


def cost_usd(config: AIConfig, input_tokens: int, output_tokens: int) -> float | None:
    """Price a call from its real token counts. None if the model has no listed price."""
    price = config.pricing.get(config.model)
    if price is None:
        return None
    return round((input_tokens * price.input + output_tokens * price.output) / 1_000_000, 6)


class AIAnalyst:
    def __init__(self, config: AppConfig, provider: AIProvider | None = None) -> None:
        self._config = config
        self._provider = provider or build_provider(config)

    def assess(
        self, mail: ParsedEmail, hits: Sequence[HeuristicHit], intel: Sequence[IntelResult]
    ) -> tuple[AIVerdict | None, str]:
        """Return (verdict, status). Failure is a status, never an exception."""
        if self._provider is None:
            return None, NOT_CONFIGURED
        findings = build_findings(mail, hits, intel, self._config.organisation.internal_domains)
        started = time.perf_counter()
        try:
            completion = self._provider.assess(SYSTEM_PROMPT, findings)
        except AIProviderError as exc:
            logger.warning("ai_verdict_failed", extra={"reason": str(exc)})
            return None, f"Unavailable: {exc}"
        verdict = self._to_verdict(
            completion, self._provider.name, time.perf_counter() - started, mail
        )
        logger.info("ai_verdict", extra={"verdict": verdict.verdict, **verdict.usage.model_dump()})
        return verdict, "Completed"

    def _to_verdict(
        self, completion: Completion, provider: str, seconds: float, mail: ParsedEmail
    ) -> AIVerdict:
        answer = completion.assessment
        hosts = {mail.sender.domain, *(url.host for url in mail.urls)}
        mapped = {
            found.id: found
            for item in answer.techniques
            if (found := technique(item.id, defang_text(item.rationale, hosts)))
        }
        return AIVerdict(
            verdict=Verdict(answer.verdict),
            confidence=max(0, min(100, answer.confidence)),
            executive_summary=defang_text(answer.executive_summary, hosts),
            explanation=defang_text(answer.explanation, hosts),
            techniques=list(mapped.values()),
            recommended_actions=[defang_text(a, hosts) for a in answer.recommended_actions[:5]],
            usage=AIUsage(
                provider=provider,
                model=completion.model,
                input_tokens=completion.input_tokens,
                output_tokens=completion.output_tokens,
                cost_usd=cost_usd(
                    self._config.ai, completion.input_tokens, completion.output_tokens
                ),
                latency_seconds=round(seconds, 2),
            ),
        )
