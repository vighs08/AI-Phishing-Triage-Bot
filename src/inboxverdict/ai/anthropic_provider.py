"""Anthropic Messages API with structured output."""

from __future__ import annotations

import logging

import anthropic
from pydantic import ValidationError

from inboxverdict.ai.base import Assessment, Completion
from inboxverdict.config import AIConfig
from inboxverdict.errors import AIProviderError

logger = logging.getLogger(__name__)


class AnthropicProvider:
    name = "anthropic"

    def __init__(
        self, config: AIConfig, api_key: str, client: anthropic.Anthropic | None = None
    ) -> None:
        self._config = config
        self._client = client or anthropic.Anthropic(
            api_key=api_key, timeout=config.timeout_seconds
        )

    def assess(self, system: str, findings: str) -> Completion:
        try:
            response = self._client.messages.parse(
                model=self._config.model,
                max_tokens=self._config.max_tokens,
                system=system,
                messages=[{"role": "user", "content": findings}],
                output_config={"effort": self._config.effort},
                output_format=Assessment,
            )
        except anthropic.AuthenticationError as exc:
            raise AIProviderError("API key rejected") from exc
        except anthropic.NotFoundError as exc:
            raise AIProviderError(f"Model '{self._config.model}' not found") from exc
        except anthropic.RateLimitError as exc:
            raise AIProviderError("Rate limit reached") from exc
        except anthropic.APIStatusError as exc:
            logger.warning(
                "ai_request_failed",
                extra={"status": exc.status_code, "request_id": exc.request_id},
            )
            raise AIProviderError(f"Provider returned HTTP {exc.status_code}") from exc
        except anthropic.APITimeoutError as exc:
            raise AIProviderError("Request timed out") from exc
        except anthropic.APIConnectionError as exc:
            raise AIProviderError("Could not reach the provider") from exc
        except ValidationError as exc:
            raise AIProviderError("Response did not match the expected format") from exc

        if response.stop_reason == "refusal":
            raise AIProviderError("The model declined to assess this email")
        if response.parsed_output is None:
            raise AIProviderError(f"No usable answer (stop reason: {response.stop_reason})")
        usage = response.usage
        return Completion(
            assessment=response.parsed_output,
            model=response.model,
            input_tokens=usage.input_tokens
            + (usage.cache_creation_input_tokens or 0)
            + (usage.cache_read_input_tokens or 0),
            output_tokens=usage.output_tokens,
        )
