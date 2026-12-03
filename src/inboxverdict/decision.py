"""Combine the rule-based and AI verdicts into the final one."""

from __future__ import annotations

from dataclasses import dataclass

from inboxverdict.models import AIVerdict, RuleVerdict, Verdict


@dataclass(frozen=True)
class Decision:
    verdict: Verdict
    needs_review: bool
    basis: str


def decide(rule: RuleVerdict, ai: AIVerdict | None, min_confidence_to_clear: int) -> Decision:
    """The AI may raise severity freely, but its power to lower it is limited.

    The sender controls part of what the AI reads. If a crafted subject line talks the
    model into "Clean", a strong rule-based verdict must still stand.
    """
    if ai is None:
        return Decision(
            rule.verdict, rule.verdict is Verdict.SUSPICIOUS, "Rule-based score only, no AI verdict"
        )
    if ai.verdict is rule.verdict:
        return Decision(rule.verdict, rule.verdict is Verdict.SUSPICIOUS, "Rules and AI agree")
    if ai.verdict.rank > rule.verdict.rank:
        return Decision(ai.verdict, True, f"AI raised the rule-based verdict from {rule.verdict}")
    if rule.verdict is Verdict.SUSPICIOUS and ai.confidence >= min_confidence_to_clear:
        return Decision(
            ai.verdict,
            True,
            f"AI cleared a rule-based {rule.verdict} at {ai.confidence}% confidence",
        )
    return Decision(
        rule.verdict, True, f"Rules kept at {rule.verdict}, although the AI said {ai.verdict}"
    )
