"""Extract visible text and link targets from HTML without rendering it."""

from __future__ import annotations

import re
from html import unescape
from html.parser import HTMLParser

# HTMLParser is quadratic on some malformed input, so only this much is fully parsed.
MAX_PARSED_CHARACTERS = 500_000
_HREF = re.compile(r"""\b(?:href|action)\s{0,20}=\s{0,20}["']?([^"'\s>]+)""", re.IGNORECASE)

_INVISIBLE = {"script", "style", "head", "title"}
_BLOCK = {"p", "div", "br", "tr", "li", "h1", "h2", "h3", "table"}


class LinkExtractor(HTMLParser):
    """Collects (target, displayed text, element) for links and form actions."""

    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.links: list[tuple[str, str, str]] = []
        self._text: list[str] = []
        self._skip_depth = 0
        self._href: str | None = None
        self._anchor_text: list[str] = []

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        attributes = {name: value or "" for name, value in attrs}
        if tag in _INVISIBLE:
            self._skip_depth += 1
        elif tag in _BLOCK:
            self._text.append("\n")
        if tag == "a":
            self._close_anchor()
            self._href = attributes.get("href", "")
        elif tag == "area" and attributes.get("href"):
            self.links.append((attributes["href"], "", "image map"))
        elif tag == "form" and attributes.get("action"):
            self.links.append((attributes["action"], "", "form"))

    def handle_endtag(self, tag: str) -> None:
        if tag in _INVISIBLE:
            self._skip_depth = max(0, self._skip_depth - 1)
        elif tag == "a":
            self._close_anchor()

    def handle_data(self, data: str) -> None:
        if self._skip_depth:
            return
        self._text.append(data)
        if self._href is not None:
            self._anchor_text.append(data)

    def close(self) -> None:
        super().close()
        self._close_anchor()

    def _close_anchor(self) -> None:
        if self._href:
            self.links.append((self._href, " ".join("".join(self._anchor_text).split()), "link"))
        self._href = None
        self._anchor_text = []

    @property
    def text(self) -> str:
        lines = (" ".join(line.split()) for line in "".join(self._text).splitlines())
        return "\n".join(line for line in lines if line)


def extract_links(html: str) -> tuple[str, list[tuple[str, str, str]]]:
    """Return (visible text, [(target, displayed text, element), ...])."""
    extractor = LinkExtractor()
    head, rest = html[:MAX_PARSED_CHARACTERS], html[MAX_PARSED_CHARACTERS:]
    # An unfinished tag at the end is never rendered, and is slow to reparse.
    cut = head.rfind("<")
    extractor.feed(head if cut <= head.rfind(">") else head[: head.rfind(">") + 1])
    extractor.close()
    if not rest:
        return extractor.text, extractor.links
    # Padding must not hide a link, so the remainder still gets a linear scan. It starts
    # slightly early in case the cut fell inside a tag.
    remainder = head[-5000:] + rest
    links = [(unescape(m[1]), "", "link") for m in _HREF.finditer(remainder)]
    return extractor.text, extractor.links + links
