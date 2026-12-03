"""Any endpoint that speaks the OpenAI chat completions format (OpenAI, Ollama, vLLM)."""

from __future__ import annotations

import httpx
from pydantic import ValidationError

from inboxverdict.ai.base import Assessment, Completion
from inboxverdict.config import AIConfig
from inboxverdict.errors import AIProviderError


class OpenAICompatibleProvider:
    name = "openai_compatible"

    def __init__(
        self, config: AIConfig, api_key: str | None, transport: httpx.BaseTransport | None = None
    ) -> None:
        self._config = config
        self._headers = {"Authorization": f"Bearer {api_key}"} if api_key else {}
        self._transport = transport

    def assess(self, system: str, findings: str) -> Completion:
        payload = {
            "model": self._config.model,
            "messages": [
                {"role": "system", "content": system},
                {"role": "user", "content": findings},
            ],
            "response_format": {
                "type": "json_schema",
                "json_schema": {
                    "name": "assessment",
                    "strict": True,
                    "schema": Assessment.model_json_schema(),
                },
            },
        }
        try:
            with httpx.Client(
                timeout=self._config.timeout_seconds, transport=self._transport
            ) as client:
                response = client.post(
                    f"{self._config.base_url.rstrip('/')}/chat/completions",
                    json=payload,
                    headers=self._headers,
                )
                response.raise_for_status()
                body = response.json()
            usage = body.get("usage") or {}
            return Completion(
                assessment=Assessment.model_validate_json(body["choices"][0]["message"]["content"]),
                model=body.get("model", self._config.model),
                input_tokens=usage.get("prompt_tokens", 0),
                output_tokens=usage.get("completion_tokens", 0),
            )
        except httpx.HTTPStatusError as exc:
            raise AIProviderError(f"Provider returned HTTP {exc.response.status_code}") from exc
        except httpx.TimeoutException as exc:
            raise AIProviderError("Request timed out") from exc
        except httpx.HTTPError as exc:
            raise AIProviderError("Could not reach the provider") from exc
        except (ValidationError, KeyError, IndexError, TypeError, ValueError) as exc:
            raise AIProviderError("Response did not match the expected format") from exc
