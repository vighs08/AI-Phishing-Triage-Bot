"""Triage the newest emails in an IMAP mailbox. The mailbox is never changed."""

from __future__ import annotations

import imaplib
import logging
import re
import ssl
from collections.abc import Callable, Iterator
from contextlib import suppress
from dataclasses import dataclass, field

from inboxverdict.config import AppConfig, MailboxConfig
from inboxverdict.enrichment import Enricher
from inboxverdict.errors import InboxVerdictError, MailboxError
from inboxverdict.models import TriageReport, Verdict
from inboxverdict.parser.eml import MAX_EMAIL_BYTES
from inboxverdict.pipeline import TriagePipeline

logger = logging.getLogger(__name__)

_UID = re.compile(rb"\bUID (\d+)")
_SIZE = re.compile(rb"\bRFC822\.SIZE (\d+)")


@dataclass
class ScanResult:
    total: int = 0
    verdicts: dict[Verdict, int] = field(default_factory=lambda: dict.fromkeys(Verdict, 0))
    failed: int = 0


@dataclass(frozen=True)
class _Listed:
    uid: str
    size: int


class MailboxReader:
    """A read-only IMAP session. Use it as a context manager."""

    def __init__(self, settings: MailboxConfig, address: str, password: str) -> None:
        address, password = address.strip(), password.strip()
        if settings.host.endswith("gmail.com"):
            password = "".join(password.split())  # Google displays app passwords with spaces
        if not address or not password:
            raise MailboxError("Enter your email address and app password.")
        try:
            self._imap = imaplib.IMAP4_SSL(
                settings.host,
                settings.port,
                ssl_context=ssl.create_default_context(),
                timeout=settings.timeout_seconds,
            )
        except (OSError, imaplib.IMAP4.error) as exc:
            raise MailboxError(
                f"Could not connect to {settings.host}. Check your internet connection and "
                "the mailbox section of config.yaml."
            ) from exc
        try:
            self._login(settings, address, password)
            self._count = self._open(settings.folder)
        except BaseException:
            self.close()
            raise

    def _login(self, settings: MailboxConfig, address: str, password: str) -> None:
        # The server's reply is not repeated or chained, so no credential can reach a log.
        try:
            self._imap.login(address, password)
        except (imaplib.IMAP4.error, UnicodeError):
            raise MailboxError(
                f"{settings.host} refused the sign-in. Use an app password, not your normal "
                "password, and check the address."
            ) from None
        except OSError as exc:
            raise MailboxError(f"The connection to {settings.host} was lost.") from exc

    def _open(self, folder: str) -> int:
        quoted = '"' + folder.replace("\\", "\\\\").replace('"', '\\"') + '"'
        try:
            status, data = self._imap.select(quoted, readonly=True)
        except (OSError, imaplib.IMAP4.error) as exc:
            raise MailboxError(f"Could not open the folder {folder}.") from exc
        if status != "OK":
            raise MailboxError(f"The folder {folder} was not found in this mailbox.")
        return int(data[0] or 0)

    def newest(self, limit: int) -> list[_Listed]:
        """List the newest messages first, without downloading them."""
        if not self._count:
            return []
        first = max(1, self._count - limit + 1)
        try:
            status, data = self._imap.fetch(f"{first}:{self._count}", "(UID RFC822.SIZE)")
        except (OSError, imaplib.IMAP4.error) as exc:
            raise MailboxError("The mail server stopped responding.") from exc
        if status != "OK":
            raise MailboxError("The mail server did not list the messages.")
        listed = []
        for line in data:
            uid = _UID.search(line) if isinstance(line, bytes) else None
            size = _SIZE.search(line) if isinstance(line, bytes) else None
            if uid and size:
                listed.append(_Listed(uid[1].decode(), int(size[1])))
        return listed[::-1]

    def download(self, uid: str) -> bytes:
        """Download one message. PEEK keeps an unread message unread."""
        try:
            _, data = self._imap.uid("FETCH", uid, "(BODY.PEEK[])")
        except (OSError, imaplib.IMAP4.error) as exc:
            raise MailboxError("The connection to the mail server was lost.") from exc
        for part in data:
            if isinstance(part, tuple):
                return bytes(part[1])
        return b""

    def close(self) -> None:
        with suppress(OSError, imaplib.IMAP4.error):
            self._imap.logout()

    def __enter__(self) -> MailboxReader:
        return self

    def __exit__(self, *_: object) -> None:
        self.close()


def _pipeline(config: AppConfig, external: bool) -> TriagePipeline:
    # The provider's own server stamps these messages, not the organisation's gateway.
    organisation = config.organisation.model_copy(
        update={"trusted_authserv_ids": config.mailbox.trusted_authserv_ids}
    )
    scoped = config.model_copy(update={"organisation": organisation})
    return TriagePipeline(scoped, use_ai=external, enricher=Enricher(scoped, enabled=external))


def scan_mailbox(
    config: AppConfig,
    address: str,
    password: str,
    limit: int,
    on_report: Callable[[TriageReport], None],
    *,
    external: bool = False,
    progress: Callable[[int, int], None] = lambda done, total: None,
) -> ScanResult:
    """Triage the newest messages, handing over each report as soon as it is ready.

    With ``external`` off, nothing about the messages leaves this machine.
    """
    pipeline = _pipeline(config, external)
    with MailboxReader(config.mailbox, address, password) as mailbox:
        listed = mailbox.newest(limit)
        result = ScanResult(total=len(listed))
        for done, (message, report) in enumerate(_triage_all(mailbox, listed, pipeline), 1):
            if report is None:
                result.failed += 1
                logger.warning("mailbox_message_skipped", extra={"uid": message.uid})
            else:
                result.verdicts[report.verdict] += 1
                on_report(report)
            progress(done, result.total)
    return result


def _triage_all(
    mailbox: MailboxReader, listed: list[_Listed], pipeline: TriagePipeline
) -> Iterator[tuple[_Listed, TriageReport | None]]:
    for message in listed:
        report = None
        if message.size <= MAX_EMAIL_BYTES:
            raw = mailbox.download(message.uid)
            try:
                report = pipeline.triage(raw, f"inbox-{message.uid}.eml")
            except InboxVerdictError:
                pass
            except Exception:  # one odd message must not end the whole scan
                logger.exception("unexpected_error", extra={"uid": message.uid})
        yield message, report
