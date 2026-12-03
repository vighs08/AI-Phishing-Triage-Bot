from __future__ import annotations

import pytest

from inboxverdict.config import Brand
from inboxverdict.heuristics import classify, run_heuristics, score
from inboxverdict.heuristics.similarity import find_lookalike, levenshtein
from inboxverdict.models import (
    Attachment,
    AuthResults,
    Category,
    ExtractedUrl,
    IntelResult,
    IOCType,
    Mailbox,
    ParsedEmail,
    Reputation,
    Verdict,
)

BRANDS = [
    Brand(name="Quillhaven", domains=["quillhaven.example"]),
    Brand(name="Apple", domains=["apple.com"]),
    Brand(name="DHL", domains=["dhl.com"]),
]


def mail(**fields) -> ParsedEmail:
    return ParsedEmail(source_name="t.eml", sha256="0" * 64, **fields)


def fired(email: ParsedEmail, config) -> set[str]:
    return {hit.rule_id for hit in run_heuristics(email, config)}


@pytest.mark.parametrize(
    ("name", "expected"),
    [
        (
            "01_credential_phish",
            {
                "IV-AUTH-01",
                "IV-AUTH-02",
                "IV-SND-01",
                "IV-DOM-01",
                "IV-URL-01",
                "IV-CNT-01",
                "IV-CNT-02",
            },
        ),
        (
            "02_malicious_attachment",
            {
                "IV-SND-01",
                "IV-DOM-01",
                "IV-URL-02",
                "IV-CNT-01",
                "IV-ATT-01",
                "IV-ATT-02",
                "IV-ATT-03",
            },
        ),
        ("03_ceo_fraud", {"IV-SND-01", "IV-SND-02", "IV-CNT-01", "IV-CNT-03"}),
        ("04_clean_newsletter", set()),
        ("05_clean_internal", {"IV-CNT-01"}),
    ],
)
def test_rules_fired_per_sample(sample, config, name, expected):
    assert fired(sample(name), config) == expected


@pytest.mark.parametrize(
    ("name", "verdict", "category"),
    [
        ("01_credential_phish", Verdict.MALICIOUS, Category.CREDENTIAL_PHISHING),
        ("02_malicious_attachment", Verdict.MALICIOUS, Category.MALWARE_DELIVERY),
        ("03_ceo_fraud", Verdict.SUSPICIOUS, Category.BEC),
        ("04_clean_newsletter", Verdict.CLEAN, Category.NONE),
        ("05_clean_internal", Verdict.CLEAN, Category.NONE),
    ],
)
def test_rule_only_verdict_per_sample(sample, config, name, verdict, category):
    hits = run_heuristics(sample(name), config)
    result = score(hits, [], config.scoring)
    assert result.verdict is verdict
    assert classify(hits, result.verdict) is category


def test_levenshtein():
    assert levenshtein("kitten", "sitting") == 3
    assert levenshtein("", "abc") == 3
    assert levenshtein("same", "same") == 0


@pytest.mark.parametrize(
    "host",
    [
        "qui11haven.test",
        "quilhaven.test",
        "quillhaven.test",
        "quillhaven-login.test",
        "app1e.test",
        "dhl-parcel.test",
    ],
)
def test_lookalikes_are_caught(host):
    assert find_lookalike(host, BRANDS, 2)


@pytest.mark.parametrize(
    "host",
    [
        "quillhaven.example",
        "login.quillhaven.example",
        "applied.test",
        "dal.test",
        "fernwick.example",
    ],
)
def test_legitimate_domains_are_not_lookalikes(host):
    assert find_lookalike(host, BRANDS, 2) is None


def test_display_name_containing_another_address(config):
    sender = Mailbox(display_name="ceo@bank.example", address="x@evil.test")
    assert "IV-SND-01" in fired(mail(sender=sender), config)


def test_executive_writing_from_inside_is_not_spoofing(config):
    sender = Mailbox(display_name="Elena Marsh", address="elena@brightfen.example")
    assert "IV-SND-01" not in fired(mail(sender=sender), config)


def test_reply_to_subdomain_of_sender_is_fine(config):
    email = mail(
        sender=Mailbox(address="a@shop.example"), reply_to=Mailbox(address="b@help.shop.example")
    )
    assert "IV-SND-02" not in fired(email, config)


def test_shortener_implicates_the_link_but_not_the_service(config):
    email = mail(urls=[ExtractedUrl(url="https://bit.ly/abc", host="bit.ly")])
    (hit,) = run_heuristics(email, config)
    assert hit.rule_id == "IV-URL-03"
    assert hit.implicated == ["https://bit.ly/abc"]


def test_punycode_and_decimal_ip_links(config):
    email = mail(
        urls=[
            ExtractedUrl(url="https://xn--pple-43d.test", host="xn--pple-43d.test"),
            ExtractedUrl(url="http://3221225985/", host="3221225985"),
        ]
    )
    assert {"IV-URL-02", "IV-URL-04"} <= fired(email, config)


def test_phrases_match_whole_words_only(config):
    assert "IV-CNT-01" not in fired(mail(text_body="The insurgently named band"), config)
    assert "IV-CNT-01" in fired(mail(text_body="This is URGENT!"), config)


def test_phrase_split_across_lines_still_matches(config):
    assert "IV-CNT-02" in fired(mail(text_body="please verify\n  your account"), config)


@pytest.mark.parametrize("filename", ["a.ISO", "invoice.html", "run.js. "])
def test_risky_extensions(config, filename):
    item = Attachment(filename=filename, content_type="x/y", size=1, sha256="a" * 64)
    assert "IV-ATT-01" in fired(mail(attachments=[item]), config)


def test_ordinary_attachment_is_quiet(config):
    item = Attachment(
        filename="minutes.v2.docx",
        content_type="x/y",
        size=1,
        sha256="a" * 64,
        archive_members=["notes.txt"],
    )
    assert fired(mail(attachments=[item]), config) == set()


def test_repeated_rule_scores_once(config):
    urls = [ExtractedUrl(url=f"http://192.0.2.{i}/", host=f"192.0.2.{i}") for i in range(5)]
    hits = run_heuristics(mail(urls=urls), config)
    assert len(hits) == 5
    assert sum(hit.points for hit in hits) == 20


def test_rule_weight_override(config):
    config.scoring.rule_weights = {"IV-AUTH-01": 99}
    (hit,) = run_heuristics(mail(auth=AuthResults(dmarc="fail")), config)
    assert hit.points == 99


def intel(reputation: Reputation) -> IntelResult:
    return IntelResult(
        source="t", indicator="x", indicator_type=IOCType.DOMAIN, reputation=reputation
    )


def test_intel_counts_once_at_its_worst(config):
    results = [intel(Reputation.MALICIOUS)] * 5 + [intel(Reputation.SUSPICIOUS)]
    assert score([], results, config.scoring).score == config.scoring.intel_malicious_points


def test_score_is_capped(config, sample):
    hits = run_heuristics(sample("01_credential_phish"), config)
    assert score(hits, [intel(Reputation.MALICIOUS)], config.scoring).score == 100
