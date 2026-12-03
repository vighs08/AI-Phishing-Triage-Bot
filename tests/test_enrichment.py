from __future__ import annotations

from collections.abc import Callable
from pathlib import Path

import httpx
import pytest
from pydantic import SecretStr

from inboxverdict.enrichment import Enricher, collect_indicators, ratelimit
from inboxverdict.enrichment.ratelimit import RateLimiter
from inboxverdict.enrichment.sources import AbuseIPDB, URLhaus, VirusTotal
from inboxverdict.models import ExtractedUrl, IOCType, Mailbox, ParsedEmail, Reputation

ROOT = Path(__file__).resolve().parent.parent


@pytest.fixture(autouse=True)
def fresh_limiters(monkeypatch):
    monkeypatch.setattr(ratelimit, "_shared", {})


@pytest.fixture
def keyed_config(config):
    config.secrets.virustotal = SecretStr("vt-key")
    config.secrets.abuseipdb = SecretStr("abuse-key")
    config.secrets.urlhaus = SecretStr("haus-key")
    return config


def public_mail() -> ParsedEmail:
    """Indicators outside the reserved ranges. All traffic is mocked."""
    return ParsedEmail(
        source_name="t.eml",
        sha256="0" * 64,
        sender=Mailbox(address="a@example.com"),
        sender_ip="8.8.8.8",
        urls=[ExtractedUrl(url="https://example.com/x", host="example.com")],
    )


def vt(malicious: int, suspicious: int = 0) -> dict:
    stats = {"malicious": malicious, "suspicious": suspicious, "harmless": 60, "undetected": 10}
    return {"data": {"attributes": {"last_analysis_stats": stats}}}


def happy_api(request: httpx.Request) -> httpx.Response:
    if request.url.host == "www.virustotal.com":
        assert request.headers["x-apikey"] == "vt-key"
        return httpx.Response(200, json=vt(12))
    if request.url.host == "api.abuseipdb.com":
        assert request.headers["key"] == "abuse-key"
        return httpx.Response(200, json={"data": {"abuseConfidenceScore": 40, "totalReports": 3}})
    assert request.headers["auth-key"] == "haus-key"
    return httpx.Response(200, json={"query_status": "no_results"})


def enrich(config, handler: Callable[[httpx.Request], httpx.Response], mail=None):
    return Enricher(config, transport=httpx.MockTransport(handler)).enrich(mail or public_mail())


def test_all_sources_are_queried(keyed_config):
    outcome = enrich(keyed_config, happy_api)
    by_key = {(r.source, r.indicator_type): r.reputation for r in outcome.results}
    assert by_key[("VirusTotal", IOCType.URL)] is Reputation.MALICIOUS
    assert by_key[("AbuseIPDB", IOCType.IP)] is Reputation.SUSPICIOUS
    assert by_key[("URLhaus", IOCType.DOMAIN)] is Reputation.UNKNOWN
    assert outcome.sources["VirusTotal"] == "2 of 2 lookups answered"


def test_missing_keys_are_skipped_without_network(config):
    def explode(request):
        raise AssertionError("no request expected")

    outcome = enrich(config, explode)
    assert outcome.results == []
    assert set(outcome.sources.values()) == {"Skipped: no API key"}


def test_second_run_is_served_from_cache(keyed_config):
    enrich(keyed_config, happy_api)

    def explode(request):
        raise AssertionError("expected a cache hit")

    outcome = enrich(keyed_config, explode)
    assert outcome.results
    assert all(r.cached for r in outcome.results)


def test_failures_are_reported_but_not_cached(keyed_config):
    keyed_config.enrichment.max_rate_limit_wait_seconds = 0
    outcome = enrich(keyed_config, lambda r: httpx.Response(500))
    assert {r.reputation for r in outcome.results} == {Reputation.ERROR}
    assert "failed" in outcome.sources["URLhaus"]
    assert not any(r.cached for r in enrich(keyed_config, happy_api).results)


@pytest.mark.parametrize(
    ("status", "detail"), [(401, "API key rejected"), (404, "Not seen before"), (418, "HTTP 418")]
)
def test_http_status_handling(keyed_config, status, detail):
    outcome = enrich(keyed_config, lambda r: httpx.Response(status))
    assert {r.detail for r in outcome.results} == {detail}


def test_429_is_retried_once(keyed_config):
    calls: dict[str, int] = {}

    def flaky(request):
        key = str(request.url) + request.content.decode()
        calls[key] = calls.get(key, 0) + 1
        if calls[key] == 1:
            return httpx.Response(429, headers={"retry-after": "0"})
        return happy_api(request)

    outcome = enrich(keyed_config, flaky)
    assert not any(r.reputation is Reputation.ERROR for r in outcome.results)


def test_long_retry_after_is_not_awaited(keyed_config):
    outcome = enrich(keyed_config, lambda r: httpx.Response(429, headers={"retry-after": "3600"}))
    assert {r.detail for r in outcome.results} == {"Quota exceeded"}


def test_timeout_and_garbage_do_not_raise(keyed_config):
    def slow(request):
        raise httpx.ReadTimeout("slow")

    assert {r.detail for r in enrich(keyed_config, slow).results} == {"Timed out"}
    garbage = enrich(keyed_config, lambda r: httpx.Response(200, text="<html>"))
    assert {r.detail for r in garbage.results} == {"Unexpected response"}


def test_excess_lookups_are_deferred(keyed_config):
    keyed_config.enrichment.virustotal_per_minute = 1
    outcome = enrich(keyed_config, happy_api)
    results = [r for r in outcome.results if r.source == "VirusTotal"]
    assert [r.reputation for r in results] == [Reputation.MALICIOUS, Reputation.SKIPPED]


def test_reserved_indicators_never_leave_the_machine(keyed_config, sample):
    requested: list[str] = []

    def record(request):
        requested.append(str(request.url))
        return httpx.Response(404)

    enrich(keyed_config, record, sample("01_credential_phish"))
    assert requested == []


def test_own_domains_are_not_collected(config, sample):
    found = collect_indicators(sample("05_clean_internal"), config.organisation.internal_domains)
    assert [kind for _, kind in found] == [IOCType.SHA256]


def test_simulated_results_are_labelled(config, sample):
    enricher = Enricher(config, fixtures=ROOT / "samples" / "intel_fixtures.json")
    outcome = enricher.enrich(sample("01_credential_phish"))
    assert outcome.simulated
    assert outcome.results
    assert all(r.simulated for r in outcome.results)


def test_rate_limiter_window():
    now = [0.0]
    limiter = RateLimiter(2, clock=lambda: now[0])
    assert limiter.reserve(5) == 0
    assert limiter.reserve(5) == 0
    assert limiter.reserve(5) is None
    now[0] = 57
    assert limiter.reserve(5) == 3
    now[0] = 200
    assert limiter.reserve(0) == 0


@pytest.mark.parametrize(
    ("malicious", "suspicious", "expected"),
    [
        (3, 0, Reputation.MALICIOUS),
        (1, 0, Reputation.SUSPICIOUS),
        (0, 1, Reputation.SUSPICIOUS),
        (0, 0, Reputation.CLEAN),
    ],
)
def test_virustotal_thresholds(malicious, suspicious, expected):
    assert VirusTotal("k").interpret(vt(malicious, suspicious), IOCType.URL)[0] is expected


def test_abuseipdb_thresholds():
    body = {"data": {"abuseConfidenceScore": 80, "totalReports": 9}}
    assert AbuseIPDB("k").interpret(body, IOCType.IP)[0] is Reputation.MALICIOUS


def test_urlhaus_listing_levels():
    source = URLhaus("k")
    listed = {"query_status": "ok", "threat": "malware_download", "url_status": "online"}
    assert source.interpret(listed, IOCType.URL) == (
        Reputation.MALICIOUS,
        "Listed: malware download (online)",
    )
    assert source.interpret(listed, IOCType.SHA256)[0] is Reputation.MALICIOUS
    assert source.interpret(listed, IOCType.DOMAIN)[0] is Reputation.SUSPICIOUS
    with pytest.raises(ValueError, match="query_status"):
        source.interpret({"query_status": "boom"}, IOCType.URL)
