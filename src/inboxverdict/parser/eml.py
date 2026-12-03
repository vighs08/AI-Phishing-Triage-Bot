"""Parse .eml files with the standard library. Nothing is executed or opened."""

from __future__ import annotations

import hashlib
import io
import logging
import re
import zipfile
from collections.abc import Iterator, Sequence
from email import message_from_bytes, policy
from email.message import EmailMessage, Message
from email.utils import getaddresses
from pathlib import Path

from inboxverdict.errors import EmailParseError
from inboxverdict.models import Attachment, ExtractedUrl, Mailbox, ParsedEmail
from inboxverdict.parser.headers import (
    find_sender_ip,
    parse_auth_results,
    parse_date,
    parse_mailbox,
    parse_received,
)
from inboxverdict.parser.html_links import extract_links
from inboxverdict.parser.indicators import clean_url, find_urls, has_public_suffix, url_host

logger = logging.getLogger(__name__)

MAX_EMAIL_BYTES = 25 * 1024 * 1024
MAX_ARCHIVE_MEMBERS = 200


def parse_eml_file(path: Path, trusted_authserv_ids: Sequence[str] = ()) -> ParsedEmail:
    """Read and parse a .eml file."""
    if not path.is_file():
        raise EmailParseError(f"File not found: {path}")
    if path.stat().st_size > MAX_EMAIL_BYTES:
        raise EmailParseError(f"{path.name} is larger than the 25 MB limit.")
    return parse_eml(path.read_bytes(), path.name, trusted_authserv_ids)


def pasted_source(text: str) -> bytes:
    """Turn pasted email source into bytes, refusing text that lost its headers.

    Without headers most checks have nothing to look at, so a phishing email could
    come back as Clean. Every delivered email has at least one Received header.
    """
    source = text.lstrip("\ufeff \t\r\n")
    headers = re.split(r"\r?\n\r?\n", source, maxsplit=1)[0]
    if not re.search(r"^Received:", headers, re.IGNORECASE | re.MULTILINE):
        raise EmailParseError(
            "The pasted text has no email headers, so the sender cannot be checked. Paste the "
            "full source, not the visible message. In Gmail: open the email, select the three "
            "dots, Show original, then Copy to clipboard."
        )
    return source.encode("utf-8", errors="replace")


def parse_eml(
    raw: bytes, source_name: str = "message.eml", trusted_authserv_ids: Sequence[str] = ()
) -> ParsedEmail:
    """Parse raw RFC 5322 bytes into a ParsedEmail."""
    try:
        return _parse(raw, source_name, trusted_authserv_ids)
    except RecursionError as exc:
        raise EmailParseError(f"{source_name} has too many nested parts to be parsed.") from exc


def _parse(raw: bytes, source_name: str, trusted_authserv_ids: Sequence[str]) -> ParsedEmail:
    if len(raw) > MAX_EMAIL_BYTES:
        raise EmailParseError(f"{source_name} is larger than the 25 MB limit.")
    message = message_from_bytes(raw, policy=policy.default)
    # Names only: reading a malformed value can crash the standard library.
    if not {"from", "received", "subject"} & {name.lower() for name in message}:
        raise EmailParseError(f"{source_name} does not look like an email: no headers were found.")

    text_parts: list[str] = []
    html_parts: list[str] = []
    attachments: list[Attachment] = []
    for part in _leaf_parts(message):
        is_body = part.get_content_maintype() == "text" and not (
            part.get_filename() or part.get_content_disposition() == "attachment"
        )
        if not is_body:
            attachments.append(_describe_attachment(part, len(attachments) + 1))
        elif part.get_content_subtype() == "html":
            html_parts.append(_decode_text(part))
        else:
            text_parts.append(_decode_text(part))

    text_body = "\n".join(text_parts)
    html_text, links = extract_links("\n".join(html_parts))
    hops = parse_received(_headers(message, "Received"))

    parsed = ParsedEmail(
        source_name=source_name,
        sha256=hashlib.sha256(raw).hexdigest(),
        subject=" ".join(_header(message, "Subject").split()),
        sender=parse_mailbox(_header(message, "From")) or Mailbox(),
        reply_to=parse_mailbox(_header(message, "Reply-To")),
        return_path=parse_mailbox(_header(message, "Return-Path")),
        recipients=_recipients(message),
        message_id=_header(message, "Message-ID").strip(),
        date=parse_date(_header(message, "Date")),
        received=hops,
        sender_ip=find_sender_ip(hops),
        auth=parse_auth_results(_headers(message, "Authentication-Results"), trusted_authserv_ids),
        text_body=text_body,
        html_text=html_text,
        urls=_collect_urls(f"{text_body}\n{html_text}", links),
        attachments=attachments,
    )
    logger.info(
        "email_parsed",
        extra={
            "email_sha256": parsed.sha256,
            "urls": len(parsed.urls),
            "attachments": len(parsed.attachments),
        },
    )
    return parsed


def _leaf_parts(message: Message) -> Iterator[Message]:
    """Walk MIME parts, treating a forwarded message as one opaque attachment."""
    if message.get_content_maintype() == "multipart" and message.is_multipart():
        for part in message.get_payload():
            if isinstance(part, Message):
                yield from _leaf_parts(part)
    else:
        yield message


def _headers(message: Message, name: str) -> list[str]:
    """Read headers, falling back to raw text when a malformed one breaks the parser."""
    try:
        return [str(value) for value in message.get_all(name, [])]
    except (ValueError, IndexError, AttributeError, TypeError):
        logger.warning("malformed_header", extra={"header": name})
        return [str(v) for k, v in message.raw_items() if k.lower() == name.lower()]


def _header(message: Message, name: str) -> str:
    return next(iter(_headers(message, name)), "")


def _recipients(message: EmailMessage) -> list[str]:
    fields = _headers(message, "To") + _headers(message, "Cc") + _headers(message, "Delivered-To")
    return list(dict.fromkeys(addr.lower() for _, addr in getaddresses(fields) if "@" in addr))


def _payload_bytes(part: Message) -> bytes:
    if part.is_multipart():  # message/rfc822
        return b"".join(p.as_bytes() for p in part.get_payload() if isinstance(p, Message))
    payload = part.get_payload(decode=True)
    return payload if isinstance(payload, bytes) else b""


def _decode_text(part: Message) -> str:
    payload = _payload_bytes(part)
    try:
        return payload.decode(part.get_content_charset() or "utf-8", errors="replace")
    except (LookupError, ValueError):  # unknown or malformed charset name
        return payload.decode("utf-8", errors="replace")


def _describe_attachment(part: Message, index: int) -> Attachment:
    payload = _payload_bytes(part)
    filename = " ".join((part.get_filename() or f"unnamed-{index}").split())
    return Attachment(
        filename=filename,
        content_type=part.get_content_type(),
        size=len(payload),
        sha256=hashlib.sha256(payload).hexdigest(),
        archive_members=_list_zip(payload) if filename.lower().endswith(".zip") else [],
    )


def _list_zip(payload: bytes) -> list[str]:
    """Read file names from the ZIP index. Members are never extracted."""
    try:
        with zipfile.ZipFile(io.BytesIO(payload)) as archive:
            return archive.namelist()[:MAX_ARCHIVE_MEMBERS]
    except (zipfile.BadZipFile, ValueError, NotImplementedError, OSError):
        logger.warning("unreadable_archive")
        return []


def _collect_urls(text: str, links: list[tuple[str, str, str]]) -> list[ExtractedUrl]:
    """Merge HTML link targets with URLs written in text, one entry per target."""
    found: dict[str, ExtractedUrl] = {}
    for target, display_text, element in links:
        url = clean_url(target)
        host = url_host(url)
        if not host or not url.lower().startswith(("http://", "https://", "ftp://")):
            continue
        entry = ExtractedUrl(
            url=url,
            host=host,
            display_text=display_text,
            display_host=_host_in_display_text(display_text),
            source=element,
        )
        # Keep the entry that shows a host: it is the one that can reveal a mismatch.
        if url not in found or (entry.display_host and not found[url].display_host):
            found[url] = entry
    for url in map(clean_url, find_urls(text)):
        host = url_host(url)
        # A URL displayed as link text is a decoy, not a destination.
        shown_as_link = any(host == entry.display_host for entry in found.values())
        if host and url not in found and not shown_as_link:
            found[url] = ExtractedUrl(url=url, host=host)
    return list(found.values())


def _host_in_display_text(text: str) -> str:
    """Return the host if the link text itself looks like an address."""
    candidate = text.strip().lower()
    if not candidate or " " in candidate:
        return ""
    has_scheme = "://" in candidate
    host = url_host(candidate if has_scheme else f"http://{candidate}")
    if not has_public_suffix(host):
        return ""
    # .zip and .mov are real TLDs, but as link text they are nearly always file names.
    if not has_scheme and host.endswith((".zip", ".mov")):
        return ""
    return host
