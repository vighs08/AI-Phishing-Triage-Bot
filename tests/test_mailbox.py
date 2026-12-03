from __future__ import annotations

import imaplib
from pathlib import Path

import pytest
from pydantic import SecretStr

from inboxverdict import mailbox
from inboxverdict.errors import MailboxError
from inboxverdict.mailbox import scan_mailbox
from inboxverdict.models import Verdict

SAMPLES = Path(__file__).resolve().parent.parent / "samples"
EMAILS = [path.read_bytes() for path in sorted(SAMPLES.glob("*.eml"))]


class FakeServer:
    """Stands in for imaplib.IMAP4_SSL and records every command."""

    def __init__(self, messages=EMAILS, *, sizes=None, drop_after=None):
        self.messages = list(messages)
        self.sizes = sizes or {}
        self.drop_after = drop_after
        self.calls = []

    def __call__(self, host, port, *, ssl_context, timeout):
        assert ssl_context.check_hostname
        self.calls.append(("connect", host, port))
        return self

    def login(self, address, password):
        if password != "secretpass":
            raise imaplib.IMAP4.error(f"bad login {password}")

    def select(self, folder, readonly):
        self.calls.append(("select", folder, readonly))
        if folder != '"INBOX"':
            return "NO", [b"unknown"]
        return "OK", [str(len(self.messages)).encode()]

    def fetch(self, numbers, parts):
        first, last = map(int, numbers.split(":"))
        return "OK", [
            b"%d (UID %d RFC822.SIZE %d)"
            % (n, n + 100, self.sizes.get(n + 100, len(self.messages[n - 1])))
            for n in range(first, last + 1)
        ]

    def uid(self, command, uid, parts):
        self.calls.append((command, uid, parts))
        if self.drop_after is not None:
            if self.drop_after == 0:
                raise imaplib.IMAP4.abort("gone")
            self.drop_after -= 1
        # Servers may send unrelated updates before the message.
        return "OK", [b"3 (FLAGS ())", (b"1 (BODY[] {9}", self.messages[int(uid) - 101]), b")"]

    def logout(self):
        self.calls.append(("logout",))


@pytest.fixture
def connect(monkeypatch):
    def install(*args, **kwargs):
        server = FakeServer(*args, **kwargs)
        monkeypatch.setattr(mailbox.imaplib, "IMAP4_SSL", server)
        return server

    return install


def test_scan_reports_newest_first_and_never_changes_the_mailbox(config, connect):
    server, reports, steps = connect(), [], []
    config.mailbox.trusted_authserv_ids = ["mx.brightfen.example"]
    result = scan_mailbox(
        config,
        " me@example.com ",
        "secr etpa ss",  # Google shows app passwords with spaces
        50,
        reports.append,
        progress=lambda done, total: steps.append((done, total)),
    )
    assert result.verdicts == {Verdict.MALICIOUS: 2, Verdict.SUSPICIOUS: 1, Verdict.CLEAN: 2}
    assert (result.total, result.failed) == (5, 0)
    assert [r.email.source_name for r in reports] == [f"inbox-{n}.eml" for n in range(105, 100, -1)]
    assert steps[-1] == (5, 5)
    assert ("select", '"INBOX"', True) in server.calls
    assert {c[2] for c in server.calls if c[0] == "FETCH"} == {"(BODY.PEEK[])"}
    assert server.calls[-1] == ("logout",)


def test_only_the_requested_number_is_downloaded(config, connect):
    server = connect()
    assert scan_mailbox(config, "a@b.test", "secretpass", 2, lambda _: None).total == 2
    assert [c[1] for c in server.calls if c[0] == "FETCH"] == ["105", "104"]


def test_nothing_is_sent_out_unless_asked(config, connect, monkeypatch):
    def no_network(*args, **kwargs):
        raise AssertionError("an external service was contacted")

    monkeypatch.setattr("httpx.AsyncClient", no_network)
    monkeypatch.setattr("inboxverdict.pipeline.AIAnalyst", no_network)
    config.secrets.virustotal = config.secrets.anthropic = SecretStr("key")
    connect()
    reports = []
    result = scan_mailbox(config, "a@b.test", "secretpass", 5, reports.append)
    assert result.failed == 0
    assert set(reports[0].intel_sources.values()) == {"Turned off"}
    assert reports[0].ai_status == "Turned off"


def test_the_providers_authentication_results_are_trusted(config, connect):
    message = (
        b"Received: from x.test ([203.0.113.9]) by mx.google.com; Fri, 04 Dec 2026 10:00:00 +0000\r\n"
        b"Authentication-Results: mx.google.com; spf=fail; dkim=none; dmarc=fail\r\n"
        b"From: a@x.test\r\nSubject: hi\r\n\r\nhello"
    )
    connect([message])
    reports = []
    scan_mailbox(config, "a@b.test", "secretpass", 5, reports.append)
    assert (reports[0].auth.spf, reports[0].auth.dmarc) == ("fail", "fail")


def test_unusable_messages_are_counted_not_fatal(config, connect):
    server = connect([EMAILS[0], b"", EMAILS[4]], sizes={103: 10**9})
    result = scan_mailbox(config, "a@b.test", "secretpass", 5, lambda _: None)
    assert (result.total, result.failed) == (3, 2)
    assert "103" not in [c[1] for c in server.calls if c[0] == "FETCH"]  # too big to download


def test_an_unexpected_failure_does_not_end_the_scan(config, connect, monkeypatch):
    def broken(*args, **kwargs):
        raise KeyError("bug")

    monkeypatch.setattr(mailbox.TriagePipeline, "triage", broken)
    connect()
    assert scan_mailbox(config, "a@b.test", "secretpass", 5, lambda _: None).failed == 5


def test_empty_mailbox(config, connect):
    connect([])
    assert scan_mailbox(config, "a@b.test", "secretpass", 5, lambda _: None).total == 0


def test_wrong_password_is_explained_without_repeating_it(config, connect):
    server = connect()
    with pytest.raises(MailboxError, match="app password") as caught:
        scan_mailbox(config, "a@b.test", "hunter2hunter2", 5, lambda _: None)
    assert "hunter2" not in str(caught.value)
    assert caught.value.__cause__ is None
    assert caught.value.__suppress_context__
    assert server.calls[-1] == ("logout",)


def test_missing_credentials_never_connect(config, connect):
    server = connect()
    with pytest.raises(MailboxError, match="Enter your email"):
        scan_mailbox(config, "a@b.test", "  ", 5, lambda _: None)
    assert server.calls == []


def test_unknown_folder_and_unreachable_server(config, connect, monkeypatch):
    connect()
    config.mailbox.folder = "Nope"
    with pytest.raises(MailboxError, match="Nope was not found"):
        scan_mailbox(config, "a@b.test", "secretpass", 5, lambda _: None)

    def refuse(*args, **kwargs):
        raise TimeoutError

    monkeypatch.setattr(mailbox.imaplib, "IMAP4_SSL", refuse)
    with pytest.raises(MailboxError, match="Could not connect"):
        scan_mailbox(config, "a@b.test", "secretpass", 5, lambda _: None)


def test_reports_survive_a_dropped_connection(config, connect):
    connect(drop_after=2)
    reports = []
    with pytest.raises(MailboxError, match="lost"):
        scan_mailbox(config, "a@b.test", "secretpass", 5, reports.append)
    assert len(reports) == 2
