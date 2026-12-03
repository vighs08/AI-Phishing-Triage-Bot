from __future__ import annotations

import pytest

from inboxverdict.parser.indicators import (
    defang_email,
    defang_text,
    defang_url,
    is_reserved_indicator,
    parse_ip,
    refang,
    registered_domain,
)


@pytest.mark.parametrize(
    ("raw", "safe"),
    [
        ("http://evil.test/a.php", "hxxp://evil[.]test/a.php"),
        ("https://u:p@evil.test:8080/x", "hxxps://u:p[@]evil[.]test:8080/x"),
        ("https://evil.test/?e=me@corp.example", "hxxps://evil[.]test/?e=me[@]corp[.]example"),
        ("https://evil.test", "hxxps://evil[.]test"),
    ],
)
def test_defang_url(raw: str, safe: str):
    assert defang_url(raw) == safe


def test_refang_reverses_defang():
    assert refang(defang_url("https://login.evil.test/x")) == "https://login.evil.test/x"
    assert refang(defang_email("a@evil.test")) == "a@evil.test"


def test_defang_text_covers_urls_emails_and_known_hosts():
    text = "Go to https://evil.test/x, mail a@evil.test or visit login.evil.test."
    assert defang_text(text, ["evil.test", "login.evil.test"]) == (
        "Go to hxxps://evil[.]test/x, mail a[@]evil[.]test or visit login[.]evil[.]test."
    )


def test_defang_text_is_idempotent():
    once = defang_text("https://evil.test", ["evil.test"])
    assert defang_text(once, ["evil.test"]) == once


def test_registered_domain():
    assert registered_domain("login.bank.co.uk") == "bank.co.uk"
    assert registered_domain("a.b.evil.test") == "evil.test"


def test_decimal_ip_is_recognised():
    assert str(parse_ip("3221225985")) == "192.0.2.1"
    assert parse_ip("evil.test") is None


@pytest.mark.parametrize("host", ["203.0.113.5", "a.test", "b.example", "2001:db8::1"])
def test_reserved_indicators(host: str):
    assert is_reserved_indicator(host)


def test_public_indicators_are_not_reserved():
    assert not is_reserved_indicator("8.8.8.8")
    assert not is_reserved_indicator("example.com")
