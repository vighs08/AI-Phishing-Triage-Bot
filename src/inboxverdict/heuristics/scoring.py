"""Combine rule points and threat intel into a 0-100 score and a verdict."""

from __future__ import annotations

from collections.abc import Sequence

from inboxverdict.config import ScoringConfig
from inboxverdict.models import (
    Category,
    HeuristicHit,
    IntelResult,
    Reputation,
    RuleVerdict,
    Verdict,
)


def score(
    hits: Sequence[HeuristicHit], intel: Sequence[IntelResult], config: ScoringConfig
) -> RuleVerdict:
    """Intel counts once at its worst result, so many lookups cannot inflate the score."""
    heuristic_points = sum(hit.points for hit in hits)
    reputations = {result.reputation for result in intel}
    intel_points = 0
    if Reputation.MALICIOUS in reputations:
        intel_points = config.intel_malicious_points
    elif Reputation.SUSPICIOUS in reputations:
        intel_points = config.intel_suspicious_points

    total = max(0, min(100, heuristic_points + intel_points))
    if total >= config.malicious_threshold:
        verdict = Verdict.MALICIOUS
    elif total >= config.suspicious_threshold:
        verdict = Verdict.SUSPICIOUS
    else:
        verdict = Verdict.CLEAN
    return RuleVerdict(
        score=total, verdict=verdict, heuristic_points=heuristic_points, intel_points=intel_points
    )


def classify(hits: Sequence[HeuristicHit], verdict: Verdict) -> Category:
    """Name the kind of attack from the rules that fired."""
    if verdict is Verdict.CLEAN:
        return Category.NONE
    fired = {hit.rule_id for hit in hits}
    if fired & {"IV-ATT-01", "IV-ATT-02", "IV-ATT-03"}:
        return Category.MALWARE_DELIVERY
    if "IV-CNT-03" in fired and fired & {"IV-SND-01", "IV-SND-02"}:
        return Category.BEC
    if fired & {"IV-CNT-02", "IV-URL-01", "IV-DOM-01"}:
        return Category.CREDENTIAL_PHISHING
    return Category.UNCLASSIFIED
