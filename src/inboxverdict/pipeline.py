"""The triage pipeline: parse, check, enrich, judge and assemble the report."""

from __future__ import annotations

import logging
import re
import time
from collections.abc import Callable, Sequence
from datetime import UTC, datetime
from pathlib import Path

from inboxverdict import PRODUCT_NAME, __version__, playbook
from inboxverdict.ai import AIAnalyst
from inboxverdict.attack import technique
from inboxverdict.config import AppConfig
from inboxverdict.decision import decide
from inboxverdict.enrichment import Enricher, EnrichmentOutcome
from inboxverdict.heuristics import classify, run_heuristics, score
from inboxverdict.heuristics.engine import RULE_COUNT
from inboxverdict.models import (
    IOC,
    AIVerdict,
    EmailSummary,
    HeuristicHit,
    IntelResult,
    IOCType,
    ParsedEmail,
    Reputation,
    Severity,
    Technique,
    TimelineEvent,
    TriageReport,
    Verdict,
)
from inboxverdict.parser import parse_eml
from inboxverdict.parser.indicators import (
    belongs_to,
    defang_email,
    defang_host,
    defang_text,
    defang_url,
    parse_ip,
    registered_domain,
    url_host,
)

logger = logging.getLogger(__name__)

Progress = Callable[[str], None]

_SEVERITY = {
    Verdict.MALICIOUS: Severity.HIGH,
    Verdict.SUSPICIOUS: Severity.MEDIUM,
    Verdict.CLEAN: Severity.INFO,
}
_REPUTATION_ORDER = (
    Reputation.MALICIOUS,
    Reputation.SUSPICIOUS,
    Reputation.CLEAN,
    Reputation.UNKNOWN,
    Reputation.ERROR,
    Reputation.SKIPPED,
)
# Control characters can hijack a terminal; bidi overrides can disguise a file name.
_UNSAFE_CHARACTERS = re.compile("[\x00-\x1f\x7f-\x9f​-‏‪-‮⁠-⁩﻿]")


class TriagePipeline:
    """Reusable across emails. Construct once, then call ``triage`` per message."""

    def __init__(
        self,
        config: AppConfig,
        *,
        use_ai: bool = True,
        intel_fixtures: Path | None = None,
        analyst: AIAnalyst | None = None,
        enricher: Enricher | None = None,
    ) -> None:
        self._config = config
        self._enricher = enricher or Enricher(config, fixtures=intel_fixtures)
        self._analyst: AIAnalyst | None = None
        if use_ai and config.ai.enabled:
            self._analyst = analyst or AIAnalyst(config)

    def triage(
        self, raw: bytes, source_name: str, progress: Progress = lambda _: None
    ) -> TriageReport:
        """Triage one email. Raises EmailParseError if the input is not an email."""
        started_at, clock = datetime.now(UTC), time.perf_counter()

        progress("Parsing headers, links and attachments")
        mail = parse_eml(raw, source_name, self._config.organisation.trusted_authserv_ids)
        progress("Running heuristic checks")
        hits = run_heuristics(mail, self._config)
        progress("Checking threat intelligence")
        intel = self._enricher.enrich(mail)
        ai: AIVerdict | None = None
        ai_status = "Turned off"
        if self._analyst:
            progress("Requesting the AI verdict")
            ai, ai_status = self._analyst.assess(mail, hits, intel.results)
        progress("Assembling the report")
        return self._assemble(mail, hits, intel, ai, ai_status, started_at, clock)

    def _assemble(
        self,
        mail: ParsedEmail,
        hits: list[HeuristicHit],
        intel: EnrichmentOutcome,
        ai: AIVerdict | None,
        ai_status: str,
        started_at: datetime,
        clock: float,
    ) -> TriageReport:
        rule = score(hits, intel.results, self._config.scoring)
        decision = decide(rule, ai, self._config.ai.min_confidence_to_clear)
        verdict = decision.verdict
        category = classify(hits, verdict)
        # AI prose explains the AI's verdict, so it is only used when that verdict stands.
        narrative = ai if ai and ai.verdict is verdict else None

        hosts = _hosts(mail)

        def safe(text: str) -> str:
            return defang_text(_UNSAFE_CHARACTERS.sub("�", text), hosts)

        seconds = time.perf_counter() - clock
        finished_at = datetime.now(UTC)
        explanation = narrative.explanation if narrative else playbook.explanation(hits, verdict)
        report = TriageReport(
            report_id=f"IV-{started_at:%Y%m%d}-{mail.sha256[:8].upper()}",
            generated_at=finished_at,
            analyst=self._config.report.analyst,
            # A fictional sample holds nothing to protect, so it can be published.
            tlp="TLP:CLEAR" if intel.simulated else self._config.report.tlp,
            tool_version=__version__,
            verdict=verdict,
            severity=_SEVERITY[verdict],
            category=category,
            needs_review=decision.needs_review,
            verdict_basis=decision.basis,
            executive_summary=safe(
                narrative.executive_summary
                if narrative
                else playbook.executive_summary(category, mail, verdict)
            ),
            explanation=safe(explanation),
            email=_summarise(mail, safe),
            auth=mail.auth.model_copy(update={"authserv_id": defang_host(mail.auth.authserv_id)}),
            rule=rule,
            ai=ai,
            ai_status=ai_status,
            heuristics=[
                hit.model_copy(update={"evidence": safe(hit.evidence), "implicated": []})
                for hit in hits
            ],
            iocs=self._build_iocs(mail, hits, intel.results, verdict),
            intel_sources=intel.sources,
            simulated_intel=intel.simulated,
            techniques=_map_techniques(hits, narrative) if verdict is not Verdict.CLEAN else [],
            timeline=_timeline(mail, started_at, finished_at, verdict, safe),
            actions_taken=_actions_taken(mail, hits, intel, ai),
            recommended_actions=(
                narrative.recommended_actions
                if narrative and narrative.recommended_actions
                else playbook.recommended_actions(category)
            ),
            lessons_learned=playbook.lessons_learned(category, hits),
            triage_seconds=round(seconds, 3),
        )
        logger.info(
            "triage_completed",
            extra={
                "report_id": report.report_id,
                "verdict": verdict,
                "rule_score": rule.score,
                "seconds": report.triage_seconds,
                "cost_usd": ai.usage.cost_usd if ai else None,
            },
        )
        return report

    def _build_iocs(
        self,
        mail: ParsedEmail,
        hits: Sequence[HeuristicHit],
        intel: Sequence[IntelResult],
        verdict: Verdict,
    ) -> list[IOC]:
        implicated = {value for hit in hits for value in hit.implicated}
        internal = self._config.organisation.internal_domains
        iocs = []
        for (kind, value), context in _observables(mail).items():
            host = url_host(value) if kind is IOCType.URL else value.rpartition("@")[2]
            if kind is not IOCType.SHA256 and belongs_to(host, internal):
                continue
            results = [r for r in intel if r.indicator == value and r.indicator_type is kind]
            reputation = min(
                (r.reputation for r in results),
                key=_REPUTATION_ORDER.index,
                default=Reputation.UNKNOWN,
            )
            is_implicated = value in implicated or (
                kind is IOCType.DOMAIN and registered_domain(value) in implicated
            )
            shown = _UNSAFE_CHARACTERS.sub("�", _defang(value, kind))
            iocs.append(
                IOC(
                    type=kind,
                    value=shown,
                    context=_UNSAFE_CHARACTERS.sub("�", context),
                    reputation=reputation,
                    intel=[r.model_copy(update={"indicator": shown}) for r in results],
                    recommend_block=verdict is Verdict.MALICIOUS
                    and (is_implicated or reputation is Reputation.MALICIOUS),
                )
            )
        iocs.sort(key=lambda i: (not i.recommend_block, _REPUTATION_ORDER.index(i.reputation)))
        return iocs


def _hosts(mail: ParsedEmail) -> set[str]:
    boxes = (mail.sender, mail.reply_to, mail.return_path)
    hosts = {box.domain for box in boxes if box}
    hosts |= {url.host for url in mail.urls} | {url.display_host for url in mail.urls}
    for hop in mail.received:
        hosts |= {hop.from_host.lower(), hop.by_host.lower(), hop.ip}
    return hosts


def _defang(value: str, kind: IOCType) -> str:
    if kind is IOCType.URL:
        return defang_url(value)
    if kind is IOCType.EMAIL:
        return defang_email(value)
    return value if kind is IOCType.SHA256 else defang_host(value)


def _observables(mail: ParsedEmail) -> dict[tuple[IOCType, str], str]:
    """Every indicator in the email, with where it was seen. First context wins."""
    found: dict[tuple[IOCType, str], str] = {}

    def add(kind: IOCType, value: str, context: str) -> None:
        if value:
            found.setdefault((kind, value), context)

    for url in mail.urls:
        label = "Form target" if url.source == "form" else "Link in body"
        add(IOCType.URL, url.url, label)
    for item in mail.attachments:
        add(IOCType.SHA256, item.sha256, item.filename)
    add(IOCType.EMAIL, mail.sender.address, "Sender")
    if mail.reply_to and mail.reply_to.address != mail.sender.address:
        add(IOCType.EMAIL, mail.reply_to.address, "Reply-To")
    add(IOCType.DOMAIN, mail.sender.domain, "Sender domain")
    if mail.reply_to:
        add(IOCType.DOMAIN, mail.reply_to.domain, "Reply-To domain")
    for url in mail.urls:
        ip = parse_ip(url.host)
        add(IOCType.IP if ip else IOCType.DOMAIN, str(ip) if ip else url.host, "Link host")
    add(IOCType.IP, mail.sender_ip, "Sending server")
    return found


def _summarise(mail: ParsedEmail, safe: Callable[[str], str]) -> EmailSummary:
    sender = defang_email(mail.sender.address) or "(none)"
    if mail.sender.display_name:
        sender = f"{mail.sender.display_name} <{sender}>"
    return EmailSummary(
        source_name=mail.source_name,
        sha256=mail.sha256,
        subject=safe(mail.subject) or "(no subject)",
        sender=safe(sender),
        reply_to=safe(mail.reply_to.address) if mail.reply_to else "",
        return_path=safe(mail.return_path.address) if mail.return_path else "",
        message_id=safe(mail.message_id),
        date=mail.date,
        sender_ip=defang_host(mail.sender_ip),
        hops=len(mail.received),
    )


def _map_techniques(hits: Sequence[HeuristicHit], ai: AIVerdict | None) -> list[Technique]:
    """Merge rule and AI mappings. The AI's rationale is kept where both agree."""
    mapped = {item.id: item for item in (ai.techniques if ai else [])}
    reasons: dict[str, list[str]] = {}
    for hit in hits:
        for technique_id in hit.techniques:
            titles = reasons.setdefault(technique_id, [])
            if hit.title not in titles:
                titles.append(hit.title)
    for technique_id, titles in reasons.items():
        found = technique(technique_id, ", ".join(titles))
        if found and technique_id not in mapped:
            mapped[technique_id] = found
    return sorted(mapped.values(), key=lambda item: item.id)


def _timeline(
    mail: ParsedEmail,
    started: datetime,
    finished: datetime,
    verdict: Verdict,
    safe: Callable[[str], str],
) -> list[TimelineEvent]:
    events = [
        TimelineEvent(
            timestamp=hop.timestamp.astimezone(UTC),
            event=safe(
                f"{hop.by_host or 'A server'} accepted it from {hop.from_host or 'unknown'}"
            ),
            source="Received header",
        )
        for hop in reversed(mail.received[:4])
        if hop.timestamp
    ]
    events.append(TimelineEvent(timestamp=started, event="Triage started", source=PRODUCT_NAME))
    events.append(
        TimelineEvent(timestamp=finished, event=f"Verdict issued: {verdict}", source=PRODUCT_NAME)
    )
    return events


def _actions_taken(
    mail: ParsedEmail,
    hits: Sequence[HeuristicHit],
    intel: EnrichmentOutcome,
    ai: AIVerdict | None,
) -> list[str]:
    """Only what the tool really did. Containment is listed under recommendations."""
    actions = [f"Extracted {_count(len(mail.urls), 'URL')} and parsed the sender and route headers"]
    if mail.attachments:
        actions.append(
            f"Hashed {_count(len(mail.attachments), 'attachment')} without opening anything"
        )
    fired = len({hit.rule_id for hit in hits})
    actions.append(f"Ran {RULE_COUNT} heuristic rules, {fired} fired")
    if intel.simulated:
        actions.append("Applied simulated threat intelligence (demo data)")
    elif intel.results:
        actions.append(f"Ran {_count(len(intel.results), 'threat intelligence lookup')}")
    if ai:
        actions.append(f"Obtained an independent AI verdict from {ai.usage.model}")
    actions.append("No containment was performed by this tool")
    return actions


def _count(number: int, noun: str) -> str:
    return f"{number} {noun}{'' if number == 1 else 's'}"
