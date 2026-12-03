"""A crafted email must not stall or crash the tool."""

from __future__ import annotations

import random
import time
from pathlib import Path

import pytest

from inboxverdict.errors import EmailParseError, InboxVerdictError
from inboxverdict.parser import parse_eml
from inboxverdict.parser.html_links import MAX_PARSED_CHARACTERS
from inboxverdict.pipeline import TriagePipeline
from inboxverdict.report import render_html, render_markdown

SAMPLES = Path(__file__).resolve().parent.parent / "samples"

PLAIN = b"From: a@b.test\r\n"
HTML = PLAIN + b"Content-Type: text/html\r\n\r\n"

# Inputs that trigger quadratic or recursive behaviour in a naive parser.
SLOW_INPUTS = {
    "dotted subject": PLAIN + b"Subject: " + b"a." * 100_000 + b"\r\n\r\nx",
    "unclosed tags": HTML + b"<a " * 1_000_000,
    "unclosed comments": HTML + b"<!--" * 500_000,
    "long URL": PLAIN + b"\r\nhttp://x.test/" + b"a." * 300_000,
    "nested URLs": PLAIN + b"\r\n" + b"http://x.test/" * 20_000,
}


@pytest.mark.parametrize("raw", SLOW_INPUTS.values(), ids=SLOW_INPUTS.keys())
def test_hostile_input_finishes_quickly(config, raw):
    started = time.perf_counter()
    render_html(TriagePipeline(config, use_ai=False).triage(raw, "x.eml"))
    # Generous for slow CI machines. Typical time is well under one second.
    assert time.perf_counter() - started < 10


def test_deeply_nested_mime_is_a_friendly_error():
    layers = (
        b"Content-Type: multipart/mixed; boundary=b%d\r\n\r\n--b%d\r\n" % (i, i)
        for i in range(1500)
    )
    with pytest.raises(EmailParseError, match="nested"):
        parse_eml(PLAIN + b"".join(layers) + b"\r\nhi")


def test_padding_cannot_hide_a_link():
    padding = b"<p>x</p>" * (MAX_PARSED_CHARACTERS // 8 + 100)
    raw = HTML + padding + b'<a href="https://evil.test/a?x=1&amp;y=2">Open</a>'
    assert [u.url for u in parse_eml(raw).urls] == ["https://evil.test/a?x=1&y=2"]


@pytest.mark.parametrize(
    "raw",
    [
        PLAIN + b"Received: from a\\p.test by b\\l.test; x\r\n\r\nSee a\\p.test",
        PLAIN + b'Content-Type: text/plain; charset="ut\x00f-8"\r\n\r\nhello',
        b"From: a@\r\n\r\nhello",
        b"From: =?utf-8?b?!!!?=@\r\nSubject: x\r\n\r\nhello",
    ],
    ids=["backslash in host", "null byte in charset", "empty domain", "broken encoded word"],
)
def test_malformed_headers_are_still_triaged(config, raw):
    report = TriagePipeline(config, use_ai=False).triage(raw, "x.eml")
    assert report.verdict


def test_corrupted_samples_never_crash(config):
    """A small fuzz run with a fixed seed: random damage to valid emails."""
    rng = random.Random(7)  # noqa: S311 - not used for security
    junk = [b"\x00", b"\xff\xfe", b"\r\n", b"=?utf-8?b?!!!?=", b"http://[::1", b'"', b"<", b"@"]
    seeds = [path.read_bytes() for path in sorted(SAMPLES.glob("*.eml"))]
    pipeline = TriagePipeline(config, use_ai=False)
    for _ in range(300):
        raw = bytearray(rng.choice(seeds))
        for _ in range(rng.randint(1, 12)):
            position = rng.randrange(len(raw))
            if rng.random() < 0.5:
                raw[position : position + rng.randint(0, 20)] = rng.choice(junk)
            else:
                raw[position] = rng.randrange(256)
        try:
            report = pipeline.triage(bytes(raw), "fuzz.eml")
        except InboxVerdictError:
            continue
        render_html(report)
        render_markdown(report)
