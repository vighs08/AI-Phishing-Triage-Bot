from __future__ import annotations

import hashlib
from email.message import EmailMessage
from pathlib import Path

import pytest

from inboxverdict.errors import EmailParseError
from inboxverdict.parser import parse_eml, parse_eml_file
from inboxverdict.parser.headers import find_sender_ip, parse_auth_results, parse_received


def html_mail(body: str) -> bytes:
    mail = EmailMessage()
    mail["From"] = "a@sender.test"
    mail["Subject"] = "hi"
    mail.set_content(body, subtype="html")
    return mail.as_bytes()


def test_credential_phish_headers(sample):
    mail = sample("01_credential_phish")
    assert mail.sender.display_name == "Quillhaven Security Team"
    assert mail.sender.domain == "qui11haven.test"
    assert (mail.auth.spf, mail.auth.dkim, mail.auth.dmarc) == ("softfail", "none", "fail")
    assert mail.sender_ip == "203.0.113.77"
    assert len(mail.received) == 2
    assert mail.date is not None


def test_hidden_link_target_is_extracted(sample):
    (url,) = sample("01_credential_phish").urls
    assert url.host == "signin.qui11haven.test"
    assert url.display_host == "www.quillhaven.example"


def test_attachments_are_hashed_and_listed(sample):
    document, archive = sample("02_malicious_attachment").attachments
    expected = b"Harmless sample text. This is not a real Word document and contains no macro.\n"
    assert document.sha256 == hashlib.sha256(expected).hexdigest()
    assert document.filename == "Redelivery_Form.docm"
    assert archive.archive_members == ["Delivery_Label.pdf.js"]


def test_reply_to_is_parsed(sample):
    reply_to = sample("03_ceo_fraud").reply_to
    assert reply_to is not None
    assert reply_to.domain == "executive-desk.test"


def test_internal_mail_has_no_external_sender_ip(sample):
    assert sample("05_clean_internal").sender_ip == ""


class TestAuthenticationResults:
    GENUINE = "mx.us.test; spf=fail smtp.mailfrom=x.test; dkim=none; dmarc=fail"
    FORGED = "evil.test; spf=pass; dkim=pass; dmarc=pass"

    def test_untrusted_server_is_ignored(self):
        result = parse_auth_results([self.FORGED, self.GENUINE], ["mx.us.test"])
        assert (result.spf, result.dmarc) == ("fail", "fail")

    def test_topmost_header_wins_without_a_trust_list(self):
        assert parse_auth_results([self.GENUINE, self.FORGED]).spf == "fail"

    def test_result_inside_a_comment_is_ignored(self):
        result = parse_auth_results(["mx.us.test; spf=fail (spf=pass is a lie) x=y"])
        assert result.spf == "fail"

    def test_one_passing_dkim_signature_is_enough(self):
        assert parse_auth_results(["mx; dkim=fail; dkim=pass; dkim=none"]).dkim == "pass"

    def test_missing_header(self):
        assert parse_auth_results([]).dmarc == "missing"


def test_sender_ip_skips_internal_hops_and_ignores_forged_lower_hops():
    hops = parse_received(
        [
            "from mx (mx [10.0.0.1]) by mail; Mon, 16 Nov 2026 08:00:03 +0000",
            "from real (real [198.51.100.9]) by mx; Mon, 16 Nov 2026 08:00:02 +0000",
            "from bank (bank [192.0.2.1]) by real; Mon, 16 Nov 2026 08:00:01 +0000",
        ]
    )
    assert find_sender_ip(hops) == "198.51.100.9"


def test_received_without_date_or_ip():
    (hop,) = parse_received(["from a.test by b.test with SMTP"])
    assert (hop.from_host, hop.by_host, hop.ip, hop.timestamp) == ("a.test", "b.test", "", None)


@pytest.mark.parametrize(
    ("href", "host"),
    [
        ("https://bank.example@evil.test/login", "evil.test"),
        ("https://evil.test\\@bank.example/", "evil.test"),
        ("ht\ntps://ev\til.test/", "evil.test"),
    ],
)
def test_obfuscated_links_resolve_to_their_real_host(href: str, host: str):
    # The href is inserted after encoding so line breaks survive.
    raw = html_mail('<a href="PLACEHOLDER">x</a>').replace(b"PLACEHOLDER", href.encode())
    assert [u.host for u in parse_eml(raw).urls] == [host]


def test_form_actions_count_as_urls():
    (url,) = parse_eml(html_mail('<form action="https://evil.test/post"></form>')).urls
    assert url.source == "form"


@pytest.mark.parametrize("text", ["Click here", "node.js", "report.zip", "v1.2.3"])
def test_ordinary_link_text_is_not_mistaken_for_a_host(text: str):
    (url,) = parse_eml(html_mail(f'<a href="https://site.test/">{text}</a>')).urls
    assert url.display_host == ""


def test_script_content_is_not_visible_text():
    assert parse_eml(html_mail("<script>secret()</script><p>shown</p>")).html_text == "shown"


def test_html_attachment_is_not_treated_as_body():
    mail = EmailMessage()
    mail["From"] = "a@b.test"
    mail.set_content("see attached")
    mail.add_attachment("<a href='https://evil.test'>x</a>", subtype="html", filename="inv.html")
    parsed = parse_eml(mail.as_bytes())
    assert parsed.urls == []
    assert [a.filename for a in parsed.attachments] == ["inv.html"]


def test_forwarded_message_is_one_attachment():
    inner = EmailMessage()
    inner["Subject"] = "inner"
    inner.set_content("https://inner.test/")
    outer = EmailMessage()
    outer["From"] = "a@b.test"
    outer.set_content("fyi")
    outer.add_attachment(inner)
    parsed = parse_eml(outer.as_bytes())
    assert [a.content_type for a in parsed.attachments] == ["message/rfc822"]
    assert parsed.urls == []


def test_corrupt_zip_is_survivable():
    mail = EmailMessage()
    mail["From"] = "a@b.test"
    mail.add_attachment(b"not a zip", maintype="application", subtype="zip", filename="a.zip")
    assert parse_eml(mail.as_bytes()).attachments[0].archive_members == []


def test_unknown_charset_is_survivable():
    raw = b"From: a@b.test\r\nContent-Type: text/plain; charset=made-up\r\n\r\nhello"
    assert parse_eml(raw).text_body == "hello"


@pytest.mark.parametrize("raw", [b"", b"just some text", b"\x00\xff\xfe"])
def test_non_email_is_rejected(raw: bytes):
    with pytest.raises(EmailParseError, match="does not look like an email"):
        parse_eml(raw)


def test_missing_file_is_a_friendly_error(tmp_path: Path):
    with pytest.raises(EmailParseError, match="not found"):
        parse_eml_file(tmp_path / "nope.eml")
