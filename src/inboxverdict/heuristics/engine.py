"""The rule set. Each rule looks at a parsed email and yields zero or more findings.

Adding a rule means writing one generator function and listing it in RULES.
"""

from __future__ import annotations

import logging
import re
from collections.abc import Callable, Iterable, Iterator
from dataclasses import dataclass
from pathlib import PurePosixPath

from inboxverdict.config import AppConfig
from inboxverdict.heuristics.similarity import find_lookalike
from inboxverdict.models import HeuristicHit, ParsedEmail, Severity
from inboxverdict.parser.indicators import (
    belongs_to,
    defang_email,
    defang_host,
    defang_url,
    parse_ip,
    registered_domain,
    same_organisation,
)

logger = logging.getLogger(__name__)

_EXECUTABLE = {
    ".exe", ".scr", ".com", ".pif", ".js", ".jse", ".vbs", ".vbe", ".wsf", ".hta",
    ".lnk", ".bat", ".cmd", ".ps1", ".msi", ".jar",
}  # fmt: skip
_DECOY = {".pdf", ".doc", ".docx", ".xls", ".xlsx", ".jpg", ".jpeg", ".png", ".txt"}


@dataclass(frozen=True)
class Finding:
    """What a rule reports; the engine adds points and serialises it."""

    rule_id: str
    title: str
    severity: Severity
    points: int
    evidence: str
    techniques: tuple[str, ...] = ()
    implicated: tuple[str, ...] = ()


Rule = Callable[[ParsedEmail, AppConfig], Iterator[Finding]]


def authentication(mail: ParsedEmail, config: AppConfig) -> Iterator[Finding]:
    spoofing = ("T1684.002",)
    if mail.auth.dmarc == "fail":
        yield Finding(
            "IV-AUTH-01", "DMARC failed", Severity.HIGH, 20,
            "The visible sender domain is not authenticated", spoofing,
        )  # fmt: skip
    if mail.auth.spf in {"fail", "softfail"}:
        yield Finding(
            "IV-AUTH-02", "SPF failed", Severity.MEDIUM, 10,
            f"Sending server is not authorised by the domain (spf={mail.auth.spf})", spoofing,
        )  # fmt: skip
    if mail.auth.dkim == "fail":
        yield Finding(
            "IV-AUTH-03", "DKIM signature invalid", Severity.MEDIUM, 10,
            "The message was altered or the signature is forged", spoofing,
        )  # fmt: skip


def display_name_spoofing(mail: ParsedEmail, config: AppConfig) -> Iterator[Finding]:
    """The name shown to the reader claims an identity the address does not have."""
    name, domain = mail.sender.display_name.lower(), mail.sender.domain
    if not name or not domain:
        return
    internal = config.organisation.internal_domains
    shown = defang_email(mail.sender.address)

    embedded = re.search(r"@([\w-]+(?:\.[\w-]+)+)", name)
    if embedded and not same_organisation(embedded.group(1), domain):
        claim = f"an address at {defang_host(embedded.group(1))}"
    elif not belongs_to(domain, internal) and any(
        vip.lower() in name for vip in config.organisation.vip_names
    ):
        claim = "a company executive"
    else:
        brand = next(
            (
                b
                for b in config.heuristics.brands
                if re.search(rf"\b{re.escape(b.name.lower())}\b", name)
                and not belongs_to(domain, b.domains)
            ),
            None,
        )
        if brand is None:
            return
        claim = brand.name
    yield Finding(
        "IV-SND-01", "Display name spoofing", Severity.HIGH, 25,
        f"'{mail.sender.display_name}' claims to be {claim} but was sent from {shown}",
        ("T1684.001",), (mail.sender.address,),
    )  # fmt: skip


def reply_to_mismatch(mail: ParsedEmail, config: AppConfig) -> Iterator[Finding]:
    if (
        mail.reply_to
        and mail.reply_to.domain
        and mail.sender.domain
        and not same_organisation(mail.reply_to.domain, mail.sender.domain)
    ):
        yield Finding(
            "IV-SND-02", "Reply-To mismatch", Severity.MEDIUM, 15,
            f"Replies go to {defang_email(mail.reply_to.address)}, not the sender's domain",
            ("T1684.001",), (mail.reply_to.address, mail.reply_to.domain),
        )  # fmt: skip


def lookalike_domain(mail: ParsedEmail, config: AppConfig) -> Iterator[Finding]:
    """One finding per registered domain, across the sender and every link."""
    hosts = [mail.sender.domain, *(url.host for url in mail.urls)]
    if mail.reply_to:
        hosts.append(mail.reply_to.domain)
    seen: set[str] = set()
    for host in hosts:
        domain = registered_domain(host) if host else ""
        if not domain or domain in seen or parse_ip(host):
            continue
        seen.add(domain)
        settings = config.heuristics
        reason = find_lookalike(host, settings.brands, settings.lookalike_max_distance)
        if reason:
            urls = [u.url for u in mail.urls if registered_domain(u.host) == domain]
            yield Finding(
                "IV-DOM-01", "Lookalike domain", Severity.HIGH, 30,
                f"{defang_host(domain)} {reason}",
                ("T1583.001", "T1684.001", *(("T1566.002",) if urls else ())), (domain, *urls),
            )  # fmt: skip


def deceptive_links(mail: ParsedEmail, config: AppConfig) -> Iterator[Finding]:
    link = ("T1566.002", "T1204.001")
    for url in mail.urls:
        if url.display_host and not same_organisation(url.display_host, url.host):
            yield Finding(
                "IV-URL-01", "Link text hides its destination", Severity.HIGH, 25,
                f"Shows {defang_host(url.display_host)} but opens {defang_host(url.host)}",
                link, (url.url, url.host),
            )  # fmt: skip
        if parse_ip(url.host):
            yield Finding(
                "IV-URL-02", "Link to a raw IP address", Severity.MEDIUM, 20,
                defang_url(url.url), link, (url.url, url.host),
            )  # fmt: skip
        if belongs_to(url.host, config.heuristics.url_shorteners):
            # The shortener itself is legitimate, so only the full URL is implicated.
            yield Finding(
                "IV-URL-03", "Shortened URL", Severity.LOW, 10,
                defang_url(url.url), link, (url.url,),
            )  # fmt: skip
        if "xn--" in url.host:
            yield Finding(
                "IV-URL-04", "Internationalised (punycode) domain", Severity.MEDIUM, 15,
                defang_host(url.host), link, (url.url, url.host),
            )  # fmt: skip


_MAX_PHRASE_TEXT = 500_000


def _matched_phrases(text: str, phrases: Iterable[str]) -> list[str]:
    normalised = " ".join(text[:_MAX_PHRASE_TEXT].lower().split())
    return [p for p in phrases if re.search(rf"\b{re.escape(p.lower())}\b", normalised)]


def language(mail: ParsedEmail, config: AppConfig) -> Iterator[Finding]:
    settings, text = config.heuristics, mail.searchable_text
    checks: tuple[tuple[str, str, Severity, int, list[str], tuple[str, ...]], ...] = (
        ("IV-CNT-01", "Urgency or pressure", Severity.LOW, 10, settings.urgency_phrases, ()),
        (
            "IV-CNT-02", "Credential-harvesting language", Severity.MEDIUM, 15,
            settings.credential_phrases, (),
        ),
        (
            "IV-CNT-03", "Payment or secrecy request", Severity.MEDIUM, 15,
            settings.payment_phrases, ("T1657",),
        ),
    )  # fmt: skip
    for rule_id, title, severity, points, phrases, techniques in checks:
        if matched := _matched_phrases(text, phrases):
            evidence = ", ".join(f"'{phrase}'" for phrase in matched[:4])
            yield Finding(rule_id, title, severity, points, evidence, techniques)


def _suffixes(filename: str) -> list[str]:
    # Trailing dots and spaces are stripped by Windows, so strip them here too.
    return [s.strip() for s in PurePosixPath(filename.lower().rstrip(". ")).suffixes]


def risky_attachments(mail: ParsedEmail, config: AppConfig) -> Iterator[Finding]:
    for item in mail.attachments:
        suffixes = _suffixes(item.filename)
        members = [m for m in item.archive_members if set(_suffixes(m)[-1:]) & _EXECUTABLE]
        if set(suffixes[-1:]) & {e.lower() for e in config.heuristics.risky_extensions}:
            yield Finding(
                "IV-ATT-01", "High-risk attachment type", Severity.HIGH, 30,
                item.filename, ("T1566.001", "T1204.002"), (item.sha256,),
            )  # fmt: skip
        if members:
            yield Finding(
                "IV-ATT-02", "Executable inside an archive", Severity.HIGH, 35,
                f"{item.filename} contains {', '.join(members[:3])}",
                ("T1566.001", "T1204.002"), (item.sha256,),
            )  # fmt: skip
        for name in (item.filename, *members):
            parts = _suffixes(name)
            if len(parts) >= 2 and parts[-2] in _DECOY and parts[-1] in _EXECUTABLE:
                yield Finding(
                    "IV-ATT-03", "Double file extension", Severity.HIGH, 15,
                    name, ("T1036.007",), (item.sha256,),
                )  # fmt: skip
                break


RULES: tuple[Rule, ...] = (
    authentication,
    display_name_spoofing,
    reply_to_mismatch,
    lookalike_domain,
    deceptive_links,
    language,
    risky_attachments,
)

RULE_COUNT = 16  # distinct rule IDs above, checked by a test


def run_heuristics(mail: ParsedEmail, config: AppConfig) -> list[HeuristicHit]:
    """Run every rule. A rule's points count once, however many times it fires."""
    hits: list[HeuristicHit] = []
    scored: set[str] = set()
    for rule in RULES:
        for finding in rule(mail, config):
            points = config.scoring.rule_weights.get(finding.rule_id, finding.points)
            hits.append(
                HeuristicHit(
                    rule_id=finding.rule_id,
                    title=finding.title,
                    severity=finding.severity,
                    points=0 if finding.rule_id in scored else points,
                    evidence=finding.evidence,
                    techniques=list(finding.techniques),
                    implicated=list(finding.implicated),
                )
            )
            scored.add(finding.rule_id)
    hits.sort(key=lambda hit: -hit.points)
    logger.info("heuristics_completed", extra={"rules_fired": sorted(scored)})
    return hits
