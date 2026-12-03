"""The MITRE ATT&CK techniques InboxVerdict can map to (Enterprise, v20.1)."""

from __future__ import annotations

from inboxverdict.models import Technique

ATTACK_VERSION = "v20.1"

_TECHNIQUES = {
    "T1566.001": ("Phishing: Spearphishing Attachment", "Initial Access"),
    "T1566.002": ("Phishing: Spearphishing Link", "Initial Access"),
    "T1204.001": ("User Execution: Malicious Link", "Execution"),
    "T1204.002": ("User Execution: Malicious File", "Execution"),
    "T1036.007": ("Masquerading: Double File Extension", "Stealth"),
    "T1684.001": ("Social Engineering: Impersonation", "Stealth"),
    "T1684.002": ("Social Engineering: Email Spoofing", "Stealth"),
    "T1583.001": ("Acquire Infrastructure: Domains", "Resource Development"),
    "T1657": ("Financial Theft", "Impact"),
}

KNOWN_IDS = tuple(_TECHNIQUES)


def technique(technique_id: str, rationale: str = "") -> Technique | None:
    """Look up a technique. Unknown IDs return None, so invented ones are dropped."""
    entry = _TECHNIQUES.get(technique_id.strip().upper())
    if entry is None:
        return None
    return Technique(
        id=technique_id.strip().upper(), name=entry[0], tactic=entry[1], rationale=rationale
    )
