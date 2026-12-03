"""One class per threat intelligence API: how to ask, and how to read the answer."""

from __future__ import annotations

import base64
from abc import ABC, abstractmethod
from typing import Any, ClassVar

import httpx

from inboxverdict.models import IntelResult, IOCType, Reputation

Answer = tuple[Reputation, str]


class IntelSource(ABC):
    name: ClassVar[str]
    supported: ClassVar[frozenset[IOCType]]

    def __init__(self, api_key: str) -> None:
        self._api_key = api_key

    @abstractmethod
    def request(self, indicator: str, kind: IOCType) -> httpx.Request:
        """Build the lookup request."""

    @abstractmethod
    def interpret(self, body: dict[str, Any], kind: IOCType) -> Answer:
        """Turn a successful response into a reputation and a one-line detail."""

    def result(self, indicator: str, kind: IOCType, answer: Answer) -> IntelResult:
        return IntelResult(
            source=self.name,
            indicator=indicator,
            indicator_type=kind,
            reputation=answer[0],
            detail=answer[1],
        )


class VirusTotal(IntelSource):
    name = "VirusTotal"
    supported = frozenset({IOCType.URL, IOCType.DOMAIN, IOCType.SHA256})
    _base = "https://www.virustotal.com/api/v3"

    def request(self, indicator: str, kind: IOCType) -> httpx.Request:
        if kind is IOCType.URL:
            # The URL's identifier is looked up; the URL is not submitted for scanning.
            identifier = base64.urlsafe_b64encode(indicator.encode()).decode().rstrip("=")
            path = f"urls/{identifier}"
        elif kind is IOCType.SHA256:
            path = f"files/{indicator}"
        else:
            path = f"domains/{indicator}"
        return httpx.Request("GET", f"{self._base}/{path}", headers={"x-apikey": self._api_key})

    def interpret(self, body: dict[str, Any], kind: IOCType) -> Answer:
        stats = body["data"]["attributes"]["last_analysis_stats"]
        malicious, suspicious = int(stats["malicious"]), int(stats["suspicious"])
        total = sum(
            int(stats.get(k, 0)) for k in ("malicious", "suspicious", "harmless", "undetected")
        )
        detail = f"{malicious}/{total} engines flag it as malicious"
        # One or two engines out of ~90 are often false positives.
        if malicious >= 3:
            return Reputation.MALICIOUS, detail
        if malicious or suspicious:
            return Reputation.SUSPICIOUS, detail
        return (Reputation.CLEAN, detail) if total else (Reputation.UNKNOWN, "Not analysed yet")


class AbuseIPDB(IntelSource):
    name = "AbuseIPDB"
    supported = frozenset({IOCType.IP})

    def request(self, indicator: str, kind: IOCType) -> httpx.Request:
        return httpx.Request(
            "GET",
            "https://api.abuseipdb.com/api/v2/check",
            params={"ipAddress": indicator, "maxAgeInDays": 90},
            headers={"Key": self._api_key, "Accept": "application/json"},
        )

    def interpret(self, body: dict[str, Any], kind: IOCType) -> Answer:
        data = body["data"]
        confidence, reports = int(data["abuseConfidenceScore"]), int(data["totalReports"])
        detail = f"Abuse confidence {confidence}%, {reports} reports in 90 days"
        if confidence >= 75:
            return Reputation.MALICIOUS, detail
        if confidence >= 25:
            return Reputation.SUSPICIOUS, detail
        return (Reputation.CLEAN if reports == 0 else Reputation.UNKNOWN), detail


class URLhaus(IntelSource):
    name = "URLhaus"
    supported = frozenset({IOCType.URL, IOCType.DOMAIN, IOCType.IP, IOCType.SHA256})
    _base = "https://urlhaus-api.abuse.ch/v1"

    def request(self, indicator: str, kind: IOCType) -> httpx.Request:
        endpoint, field = {
            IOCType.URL: ("url", "url"),
            IOCType.SHA256: ("payload", "sha256_hash"),
        }.get(kind, ("host", "host"))
        return httpx.Request(
            "POST",
            f"{self._base}/{endpoint}/",
            data={field: indicator},
            headers={"Auth-Key": self._api_key},
        )

    def interpret(self, body: dict[str, Any], kind: IOCType) -> Answer:
        status = body["query_status"]
        if status in {"no_results", "invalid_url", "invalid_host"}:
            return Reputation.UNKNOWN, "Not listed"
        if status != "ok":
            raise ValueError(f"unexpected query_status {status!r}")
        if kind is IOCType.URL:
            threat = str(body.get("threat") or "malware").replace("_", " ")
            return Reputation.MALICIOUS, f"Listed: {threat} ({body.get('url_status', 'unknown')})"
        if kind is IOCType.SHA256:
            return Reputation.MALICIOUS, f"Known payload: {body.get('signature') or 'unnamed'}"
        # Large legitimate hosts appear here too, so a host match alone is not proof.
        return Reputation.SUSPICIOUS, f"Host has served {body.get('url_count', '?')} malware URLs"
