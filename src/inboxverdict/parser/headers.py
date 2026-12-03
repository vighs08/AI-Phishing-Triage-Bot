"""Parse the headers that matter for triage: auth results, hops and mailboxes."""

from __future__ import annotations

import re
from collections.abc import Sequence
from datetime import UTC, datetime
from email.utils import parseaddr, parsedate_to_datetime

from inboxverdict.models import AuthResults, Mailbox, ReceivedHop
from inboxverdict.parser.indicators import is_internal_ip, parse_ip

_COMMENT = re.compile(r"\([^()]*\)")
_METHOD = re.compile(r"\b(spf|dkim|dmarc)\s*=\s*([a-z]+)", re.IGNORECASE)
_HOP_FROM = re.compile(r"\bfrom\s+(\S+)", re.IGNORECASE)
_HOP_BY = re.compile(r"\bby\s+(\S+)", re.IGNORECASE)
_HOP_IP = re.compile(r"\[(?:IPv6:)?([0-9a-f.:]+)\]", re.IGNORECASE)


def parse_mailbox(value: str) -> Mailbox | None:
    display_name, address = parseaddr(" ".join(value.split()))
    if not display_name and not address:
        return None
    return Mailbox(display_name=display_name.strip(), address=address.strip())


def parse_date(value: str) -> datetime | None:
    try:
        parsed = parsedate_to_datetime(value.strip())
    except (ValueError, TypeError, IndexError):
        return None
    return parsed if parsed.tzinfo else parsed.replace(tzinfo=UTC)


def parse_auth_results(headers: Sequence[str], trusted_ids: Sequence[str] = ()) -> AuthResults:
    """Read SPF, DKIM and DMARC from the header our own gateway stamped.

    A sender can inject an Authentication-Results header of their own. Headers are
    prepended in transit, so only the topmost trusted one is believed.
    """
    trusted = {item.lower() for item in trusted_ids}
    for header in headers:
        value = _COMMENT.sub(" ", " ".join(header.split()))
        identity, _, results = value.partition(";")
        authserv_id = identity.split()[0].lower() if identity.split() else ""
        if trusted and authserv_id not in trusted:
            continue
        outcomes: dict[str, str] = {}
        for method, result in _METHOD.findall(results):
            method, result = method.lower(), result.lower()
            # A message can carry several DKIM signatures; one valid one is enough.
            if method not in outcomes or result == "pass":
                outcomes[method] = result
        return AuthResults(authserv_id=authserv_id, **outcomes)
    return AuthResults()


def parse_received(headers: Sequence[str]) -> list[ReceivedHop]:
    """Parse the Received chain, newest hop first (the order it appears in)."""
    hops = []
    for header in headers:
        value = " ".join(header.split())
        route, _, date = value.rpartition(";")
        route = route or value
        origin = re.split(r"\bby\s", route, maxsplit=1)[0]
        hop_from, hop_by, hop_ip = (
            _HOP_FROM.search(route),
            _HOP_BY.search(route),
            _HOP_IP.search(origin),
        )
        hops.append(
            ReceivedHop(
                from_host=hop_from.group(1) if hop_from else "",
                by_host=hop_by.group(1).rstrip(";") if hop_by else "",
                ip=hop_ip.group(1) if hop_ip else "",
                timestamp=parse_date(date),
            )
        )
    return hops


def find_sender_ip(hops: Sequence[ReceivedHop]) -> str:
    """The first external IP that connected to us.

    Reading from the top matters: our gateway wrote that line. Anything further
    down was supplied by the sender and may be forged.
    """
    for hop in hops:
        ip = parse_ip(hop.ip) if hop.ip else None
        if ip is not None and not is_internal_ip(ip):
            return str(ip)
    return ""
