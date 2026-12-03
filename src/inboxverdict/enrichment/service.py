"""Run every lookup concurrently, with caching, rate limits and graceful failure."""

from __future__ import annotations

import asyncio
import json
import logging
from dataclasses import dataclass, field
from pathlib import Path

import httpx

from inboxverdict.config import AppConfig
from inboxverdict.enrichment.cache import IntelCache
from inboxverdict.enrichment.ratelimit import shared_limiter
from inboxverdict.enrichment.sources import AbuseIPDB, IntelSource, URLhaus, VirusTotal
from inboxverdict.errors import ConfigError
from inboxverdict.models import IntelResult, IOCType, ParsedEmail, Reputation
from inboxverdict.parser.indicators import (
    belongs_to,
    is_internal_ip,
    is_reserved_indicator,
    parse_ip,
    url_host,
)

logger = logging.getLogger(__name__)

Indicator = tuple[str, IOCType]
ALL_SOURCES = (VirusTotal.name, AbuseIPDB.name, URLhaus.name)


@dataclass
class EnrichmentOutcome:
    results: list[IntelResult] = field(default_factory=list)
    sources: dict[str, str] = field(default_factory=dict)
    simulated: bool = False


def collect_indicators(mail: ParsedEmail, internal_domains: list[str]) -> list[Indicator]:
    """List what to look up, most valuable first, because free quotas are small.

    Our own domains are left out: they are not evidence, and they should not be
    sent to third parties.
    """
    found: dict[Indicator, None] = {}
    for item in mail.attachments:
        found[(item.sha256, IOCType.SHA256)] = None
    for url in mail.urls:
        found[(url.url, IOCType.URL)] = None
    if mail.sender_ip:
        found[(mail.sender_ip, IOCType.IP)] = None
    senders = [box.domain for box in (mail.sender, mail.reply_to) if box]
    for host in [*senders, *(url.host for url in mail.urls)]:
        if not host:
            continue
        ip = parse_ip(host)
        if ip is None:
            found[(host, IOCType.DOMAIN)] = None
        elif not is_internal_ip(ip):
            found[(str(ip), IOCType.IP)] = None
    return [
        (value, kind)
        for value, kind in found
        if not (kind is IOCType.DOMAIN and belongs_to(value, internal_domains))
        and not (kind is IOCType.URL and belongs_to(url_host(value), internal_domains))
    ]


class Enricher:
    def __init__(
        self,
        config: AppConfig,
        *,
        enabled: bool = True,
        fixtures: Path | None = None,
        transport: httpx.AsyncBaseTransport | None = None,
    ) -> None:
        self._config = config
        self._settings = config.enrichment
        self._enabled = enabled
        self._fixtures = fixtures
        self._transport = transport
        self._limits = {
            VirusTotal.name: self._settings.virustotal_per_minute,
            AbuseIPDB.name: self._settings.abuseipdb_per_minute,
            URLhaus.name: self._settings.urlhaus_per_minute,
        }

    def enrich(self, mail: ParsedEmail) -> EnrichmentOutcome:
        """Look up every indicator. Never raises for a failing source."""
        if not self._enabled:
            return EnrichmentOutcome(sources=dict.fromkeys(ALL_SOURCES, "Turned off"))
        indicators = collect_indicators(mail, self._config.organisation.internal_domains)
        if self._fixtures:
            return self._from_fixtures(self._fixtures, indicators)
        return asyncio.run(self._lookup_all(indicators))

    def _active_sources(self) -> list[IntelSource]:
        secrets = self._config.secrets
        candidates = (
            (VirusTotal, secrets.virustotal),
            (AbuseIPDB, secrets.abuseipdb),
            (URLhaus, secrets.urlhaus),
        )
        return [source(key.get_secret_value()) for source, key in candidates if key]

    async def _lookup_all(self, indicators: list[Indicator]) -> EnrichmentOutcome:
        sources = self._active_sources()
        status = dict.fromkeys(ALL_SOURCES, "Skipped: no API key")
        if not sources:
            logger.info("enrichment_skipped", extra={"reason": "no API keys"})
            return EnrichmentOutcome(sources=status)

        cache = IntelCache(self._settings.cache_path, self._settings.cache_ttl_hours)
        async with httpx.AsyncClient(
            timeout=self._settings.timeout_seconds, transport=self._transport
        ) as client:
            results = await asyncio.gather(
                *(
                    self._lookup(client, cache, source, value, kind)
                    for value, kind in indicators
                    for source in sources
                    if kind in source.supported
                )
            )
        for source in sources:
            mine = [r for r in results if r.source == source.name]
            answered = [
                r for r in mine if r.reputation not in (Reputation.ERROR, Reputation.SKIPPED)
            ]
            failed = sum(r.reputation is Reputation.ERROR for r in mine)
            summary = f"{len(answered)} of {len(mine)} lookups answered"
            status[source.name] = f"{summary}, {failed} failed" if failed else summary
        return EnrichmentOutcome(results=list(results), sources=status)

    async def _lookup(
        self,
        client: httpx.AsyncClient,
        cache: IntelCache,
        source: IntelSource,
        value: str,
        kind: IOCType,
    ) -> IntelResult:
        host = url_host(value) if kind is IOCType.URL else value
        if kind is not IOCType.SHA256 and is_reserved_indicator(host):
            return source.result(
                value, kind, (Reputation.SKIPPED, "Reserved for documentation, not looked up")
            )
        if cached := cache.get(source.name, kind, value):
            return cached
        try:
            result = await self._query(client, source, value, kind)
        except httpx.TimeoutException:
            result = source.result(value, kind, (Reputation.ERROR, "Timed out"))
        except httpx.HTTPError as exc:
            result = source.result(
                value, kind, (Reputation.ERROR, f"Network error ({type(exc).__name__})")
            )
        except (KeyError, TypeError, ValueError):
            result = source.result(value, kind, (Reputation.ERROR, "Unexpected response"))
        if result.reputation is Reputation.ERROR:
            logger.warning("lookup_failed", extra={"source": source.name, "detail": result.detail})
        elif result.reputation is not Reputation.SKIPPED:
            cache.put(result)
        return result

    async def _query(
        self, client: httpx.AsyncClient, source: IntelSource, value: str, kind: IOCType
    ) -> IntelResult:
        max_wait = self._settings.max_rate_limit_wait_seconds
        limiter = shared_limiter(source.name, self._limits[source.name])
        for attempt in range(2):
            delay = limiter.reserve(max_wait)
            if delay is None:
                return source.result(
                    value, kind, (Reputation.SKIPPED, "Deferred: rate limit reached")
                )
            await asyncio.sleep(delay)
            response = await client.send(source.request(value, kind))
            retryable = response.status_code == 429 or response.status_code >= 500
            retry_after = _retry_after(response)
            if not retryable or attempt or retry_after > max_wait:
                break
            await asyncio.sleep(retry_after)

        code = response.status_code
        if code == 404:
            answer = (Reputation.UNKNOWN, "Not seen before")
        elif code in (401, 403):
            answer = (Reputation.ERROR, "API key rejected")
        elif code == 429:
            answer = (Reputation.ERROR, "Quota exceeded")
        elif not response.is_success:
            answer = (Reputation.ERROR, f"HTTP {code}")
        else:
            answer = source.interpret(response.json(), kind)
        return source.result(value, kind, answer)

    def _from_fixtures(self, path: Path, indicators: list[Indicator]) -> EnrichmentOutcome:
        """Answer from a local file. Every result is flagged as simulated."""
        try:
            table = json.loads(path.read_text(encoding="utf-8"))["indicators"]
        except (OSError, ValueError, KeyError) as exc:
            raise ConfigError(f"Cannot read the simulated intel file {path}") from exc
        results = [
            IntelResult(
                source=entry["source"],
                indicator=value,
                indicator_type=kind,
                reputation=Reputation(entry["reputation"]),
                detail=entry["detail"],
                simulated=True,
            )
            for value, kind in indicators
            for entry in table.get(value, [])
        ]
        return EnrichmentOutcome(
            results=results,
            sources=dict.fromkeys(ALL_SOURCES, "Simulated"),
            simulated=True,
        )


def _retry_after(response: httpx.Response) -> float:
    try:
        return max(0.0, float(response.headers.get("retry-after", "1")))
    except ValueError:  # the header may also be a date
        return 60.0
