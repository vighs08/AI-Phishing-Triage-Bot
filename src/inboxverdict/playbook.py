"""Standard wording per attack category, used when there is no AI verdict."""

from __future__ import annotations

from collections.abc import Sequence

from inboxverdict.models import Category, HeuristicHit, ParsedEmail, Verdict

_SUMMARY = {
    Category.CREDENTIAL_PHISHING: (
        "This email imitates a trusted organisation to steal login details. "
        "Anyone who entered a password on the linked page should be treated as compromised."
    ),
    Category.MALWARE_DELIVERY: (
        "This email carries a file type commonly used to install malware. "
        "Any computer where the attachment was opened should be isolated and checked."
    ),
    Category.BEC: (
        "The sender appears to impersonate someone the recipient trusts in order to obtain a "
        "payment. No money should move until the request is confirmed by phone."
    ),
    Category.UNCLASSIFIED: (
        "This email shows several warning signs of phishing. "
        "Recipients should not interact with it until an analyst has reviewed it."
    ),
    Category.NONE: (
        "The checks found no meaningful sign of phishing. No action is needed from the recipient."
    ),
}

_ACTIONS = {
    Category.CREDENTIAL_PHISHING: [
        "Quarantine the message in every mailbox that received it",
        "Block the listed URLs and domains at the mail gateway, proxy and DNS",
        "Search proxy logs for clicks and reset the password of anyone who visited",
        "Revoke active sessions and confirm MFA for affected accounts",
    ],
    Category.MALWARE_DELIVERY: [
        "Quarantine the message in every mailbox that received it",
        "Search EDR for the attachment hashes and isolate any host that opened them",
        "Add the hashes to the EDR blocklist and the domains to the mail gateway",
        "Detonate the attachment in an isolated sandbox to extract further indicators",
    ],
    Category.BEC: [
        "Contact the recipient now and confirm that no payment or details were sent",
        "Verify the request with the named person using a known phone number",
        "If money was sent, ask the bank to recall it immediately",
        "Quarantine the message and block the sender and Reply-To addresses",
    ],
    Category.UNCLASSIFIED: [
        "Hold the message in quarantine until an analyst has reviewed it",
        "Check whether other mailboxes received the same message",
    ],
    Category.NONE: [
        "Release the message and close the ticket",
        "Thank the reporter: reporting in doubt is the right habit",
    ],
}

_LESSONS = {
    Category.CREDENTIAL_PHISHING: [
        "Phishing-resistant MFA makes a stolen password far less useful",
        "Monitor for newly registered domains that resemble trusted brands",
    ],
    Category.MALWARE_DELIVERY: [
        "Block macro-enabled Office files and scripts in archives at the gateway",
        "Enforce the policy that blocks macros in files from the internet",
    ],
    Category.BEC: [
        "Passing SPF, DKIM and DMARC proves the domain, not the person",
        "Require call-back verification for new payees and changed bank details",
    ],
    Category.UNCLASSIFIED: ["Feed the analyst's decision back into the rule weights"],
    Category.NONE: ["No control gaps identified"],
}


def executive_summary(category: Category, mail: ParsedEmail, verdict: Verdict) -> str:
    recipients = len(mail.recipients)
    if recipients:
        noun = "mailbox" if recipients == 1 else "mailboxes"
        reach = f"The message was addressed to {recipients} {noun}."
    else:
        reach = "The recipients could not be determined."
    return f"{_SUMMARY[category]} {reach}"


def explanation(hits: Sequence[HeuristicHit], verdict: Verdict) -> str:
    """Describe the strongest findings in words when no AI explanation exists."""
    if not hits:
        return "No heuristic rule fired. The sender is consistent with the links and replies."
    strongest = "; ".join(f"{hit.title.lower()} ({hit.evidence})" for hit in hits[:3])
    if verdict is Verdict.CLEAN:
        return f"Only weak signals were found: {strongest}. They do not justify an alert."
    return f"The verdict rests mainly on these findings: {strongest}."


def recommended_actions(category: Category) -> list[str]:
    return list(_ACTIONS[category])


def lessons_learned(category: Category, hits: Sequence[HeuristicHit]) -> list[str]:
    lessons = list(_LESSONS[category])
    if any(hit.rule_id == "IV-AUTH-01" for hit in hits):
        lessons.append("The gateway delivered a DMARC failure: review the inbound DMARC policy")
    return lessons
