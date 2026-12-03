"""Lookalike-domain detection."""

from __future__ import annotations

import re

from inboxverdict.config import Brand
from inboxverdict.parser.indicators import belongs_to, domain_label

# Characters that read as another letter at a glance.
_CONFUSABLES = (("rn", "m"), ("vv", "w"), ("0", "o"), ("1", "l"), ("3", "e"), ("5", "s"))


def levenshtein(a: str, b: str) -> int:
    """Number of single-character edits needed to turn a into b."""
    previous = list(range(len(b) + 1))
    for i, char_a in enumerate(a, 1):
        current = [i]
        for j, char_b in enumerate(b, 1):
            current.append(
                min(previous[j] + 1, current[j - 1] + 1, previous[j - 1] + (char_a != char_b))
            )
        previous = current
    return previous[-1]


def _normalise(label: str) -> str:
    for lookalike, letter in _CONFUSABLES:
        label = label.replace(lookalike, letter)
    return label


def find_lookalike(host: str, brands: list[Brand], max_distance: int) -> str | None:
    """Explain which brand the host imitates, or return None."""
    label = domain_label(host)
    if not label or any(belongs_to(host, brand.domains) for brand in brands):
        return None
    for brand in brands:
        name = re.sub(r"[^a-z0-9]", "", brand.name.lower())
        # Short names collide with ordinary words, so they get less slack.
        allowed = 0 if len(name) <= 4 else min(max_distance, 1 if len(name) <= 7 else 2)
        if label == name:
            return f"uses the {brand.name} name on a domain not listed for {brand.name}"
        if name in label.split("-"):
            return f"embeds the {brand.name} name in an unrelated domain"
        if _normalise(label) == _normalise(name):
            return f"imitates {brand.name} with look-alike characters"
        for token in {label, *label.split("-")}:
            distance = levenshtein(token, name)
            if 0 < distance <= allowed:
                edits = "character" if distance == 1 else "characters"
                return f"is {distance} {edits} away from {brand.name}"
    return None
