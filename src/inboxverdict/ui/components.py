"""Pure functions that turn data into HTML. Every dynamic value is escaped here."""

from __future__ import annotations

from collections import Counter
from collections.abc import Iterable, Sequence
from html import escape
from pathlib import Path

from inboxverdict import PRODUCT_NAME, TAGLINE, theme
from inboxverdict.attack import ATTACK_VERSION
from inboxverdict.config import ScoringConfig
from inboxverdict.heuristics.engine import RULE_COUNT
from inboxverdict.mailbox import ScanResult
from inboxverdict.models import TriageReport, Verdict, format_duration
from inboxverdict.store import Metrics

REPOSITORY = "https://github.com/vighs08/AI-Phishing-Triage-Bot"

_TONE = {
    "Malicious": "bad",
    "Suspicious": "warn",
    "Clean": "good",
    "malicious": "bad",
    "suspicious": "warn",
    "clean": "good",
    "fail": "bad",
    "softfail": "warn",
    "pass": "good",
}

CSS = (
    f"<style>:root{{{theme.css_variables(theme.DARK)}--mono:{theme.MONO_STACK};}}"
    f"{(Path(__file__).parent / 'style.css').read_text(encoding='utf-8')}</style>"
)


def _wrap(body: str) -> str:
    return f'<div class="iv">{body}</div>'


def _tag(value: str) -> str:
    return f'<span class="tag {_TONE.get(value, "muted")}">{escape(value)}</span>'


def _pill(verdict: Verdict) -> str:
    return f'<span class="iv-pill sev-{_TONE[verdict]}">{escape(verdict)}</span>'


def _card(title: str, body: str) -> str:
    return f'<div class="iv-card"><h3>{title}</h3>{body}</div>'


def _table(headers: Sequence[str], rows: Iterable[Sequence[str]]) -> str:
    """Cells must already be escaped. The labels are shown when rows stack on a phone."""
    head = "".join(f"<th>{header}</th>" for header in headers)
    body = "".join(
        "<tr>"
        + "".join(
            f'<td data-label="{header}"><div>{cell}</div></td>'
            for header, cell in zip(headers, row, strict=True)
        )
        + "</tr>"
        for row in rows
    )
    return f"<table><thead><tr>{head}</tr></thead><tbody>{body}</tbody></table>"


def _list(items: Sequence[str], tag: str = "ul") -> str:
    return f"<{tag}>{''.join(f'<li>{escape(item)}</li>' for item in items)}</{tag}>"


def _hits(report: TriageReport, limit: int | None = None) -> str:
    return "".join(
        f"<li><b>{escape(hit.title)}</b><em>+{hit.points}</em><span>{escape(hit.evidence)}</span></li>"
        for hit in report.heuristics[:limit]
    )


def meter(score: int, scoring: ScoringConfig | None = None) -> str:
    """Where the score falls between the verdict thresholds."""
    scoring = scoring or ScoringConfig()
    low, high = scoring.suspicious_threshold, scoring.malicious_threshold
    zones = ((0, low, "clean"), (low, high, "suspicious"), (high, 101, "malicious"))
    parts = "".join(
        f'<i class="{"on" if start <= score < end else ""}" '
        f'style="flex:{min(end, 100) - start};background:var(--{token})"></i>'
        for start, end, token in zones
    )
    return (
        f'<div class="iv-meter" role="img" aria-label="Rule score {score} of 100. '
        f'Suspicious from {low}, Malicious from {high}."><div class="zones">{parts}</div>'
        f'<div class="mark" style="left:{score}%"></div>'
        f'<span class="tick" style="left:0">Clean</span>'
        f'<span class="tick" style="left:{low}%">Suspicious {low}+</span>'
        f'<span class="tick" style="left:{high}%">Malicious {high}+</span></div>'
    )


# --- Navigation and landing page ----------------------------------------------


def nav_style(view: str) -> str:
    """Mark the current view in the navigation."""
    return (
        f"<style>.st-key-nav .st-key-nav_{view} button"
        "{color:var(--text);background:var(--raised)}</style>"
    )


def brand() -> str:
    return _wrap(f'<div class="iv-brand">{theme.logo_image(32)}<b>{PRODUCT_NAME}</b></div>')


def hero() -> str:
    claim, _, promise = TAGLINE.partition(". ")
    return _wrap(
        f'<div class="iv-hero"><h1>{claim}.<br>{promise}</h1>'
        "<p>InboxVerdict reads a reported email the way an analyst would: the headers, the real "
        "link targets and the attachments. It then shows every reason behind its verdict and "
        "writes the incident report.</p></div>"
    )


def hero_note() -> str:
    return _wrap(
        '<div class="iv-fine">Runs on your computer. No account or API key needed to start.</div>'
    )


def exhibit(report: TriageReport, scoring: ScoringConfig | None = None) -> str:
    """The landing page's proof: a real triage of a bundled sample, not a mock-up."""
    return _wrap(
        f'<div class="iv-exhibit"><header><b>{escape(report.email.subject)}</b>'
        f"<span>{escape(report.email.sender)}</span></header><ul>{_hits(report, 4)}</ul>"
        f"<footer><div>{_pill(report.verdict)}<b>{report.rule.score}/100</b></div>"
        f"{meter(report.rule.score, scoring)}</footer></div>"
        '<div class="iv-fine" style="margin-top:12px">Real output for a fictional sample email.</div>'
    )


def landing_details() -> str:
    steps = (
        ("Add the email", "Paste its source, upload the .eml file, or check a whole inbox."),
        ("Review the evidence", "Each finding shows what was seen and how many points it added."),
        ("Act on the report", "Download a one-page PDF with indicators to block and next steps."),
    )
    checks = (
        ("Sender", "SPF, DKIM and DMARC, display-name tricks, and replies sent elsewhere."),
        ("Links", "Where each link really goes, whatever its text says."),
        ("Attachments", "Type, name and SHA256 hash. Files are never opened or run."),
        ("Lookalikes", "Domains that imitate a brand by a letter or two."),
        ("Reputation", "VirusTotal, AbuseIPDB and URLhaus, with your own keys."),
        ("AI opinion", "An optional second verdict, based on findings and not the email body."),
    )
    figures = (
        (str(RULE_COUNT), "explainable rules"),
        ("3", "reputation sources"),
        (ATTACK_VERSION, "MITRE ATT&amp;CK mapping"),
        ("4", "report formats: PDF, HTML, Markdown, JSON"),
    )
    step_html = "".join(
        f"<div><i>{number}</i><b>{title}</b><p>{text}</p></div>"
        for number, (title, text) in enumerate(steps, 1)
    )
    check_html = "".join(f"<div><b>{title}</b><p>{text}</p></div>" for title, text in checks)
    figure_html = "".join(
        f"<div><b>{value}</b><span>{label}</span></div>" for value, label in figures
    )
    return _wrap(
        '<div class="iv-section"><h2>From inbox to incident report</h2>'
        f'<div class="iv-steps">{step_html}</div></div>'
        '<div class="iv-section"><h2>What it checks</h2>'
        f'<div class="iv-checks">{check_html}</div></div>'
        f'<div class="iv-section"><div class="iv-figures">{figure_html}</div></div>'
        '<div class="iv-section"><div class="iv-split">'
        '<div class="iv-card"><h2>The AI cannot wave a threat through</h2><p>Attackers write some '
        "of the text an AI reads. So it can raise a verdict, but it can never downgrade an email "
        "the rules call Malicious.</p></div>"
        '<div class="iv-card"><h2>Your mail stays with you</h2><p>The rules run on your computer. '
        "Lookups and the AI are only used if you add keys, and neither ever receives the email "
        "body or its attachments.</p></div></div></div>"
        '<div class="iv-section"><h2>Got a suspicious email?</h2>'
        "<p>Triage it now, or start with one of the five samples.</p></div>"
    )


def landing_footer() -> str:
    return _wrap(
        '<div class="iv-foot"><span>InboxVerdict supports an analyst and does not replace one. '
        "Verdicts can be wrong.</span><span>Open source, MIT license. "
        f'<a href="{REPOSITORY}" target="_blank" rel="noopener">View on GitHub</a></span></div>'
    )


# --- Triage -------------------------------------------------------------------


def page_title(title: str, text: str = "") -> str:
    note = f"<p>{text}</p>" if text else ""
    return _wrap(f'<div class="iv-page"><h2>{title}</h2>{note}</div>')


def status_chips(ai_label: str | None, intel_sources: int) -> str:
    ai = f"AI: {escape(ai_label)}" if ai_label else "AI: no API key"
    intel = (
        f"Threat intel: {intel_sources} of 3 sources"
        if intel_sources
        else "Threat intel: no API keys"
    )
    return _wrap(
        f'<div class="iv-chips"><span><i class="on"></i>Rules: {RULE_COUNT} active</span>'
        f'<span><i class="{"on" if ai_label else ""}"></i>{ai}</span>'
        f'<span><i class="{"on" if intel_sources else ""}"></i>{intel}</span></div>'
    )


def intro(title: str, text: str) -> str:
    return _wrap(
        f'<div class="iv-intro"><b>{escape(title)}</b><span class="muted">{escape(text)}</span></div>'
    )


def recent(reports: Sequence[TriageReport], limit: int = 5) -> str:
    if not reports:
        return _wrap(
            '<h3>Recent verdicts</h3><p class="muted">Emails you triage are listed here. '
            "They are stored on this computer only.</p>"
        )
    rows = "".join(
        f"<div>{_pill(r.verdict)}<small>{r.rule.score}/100</small>"
        f'<b title="{escape(r.email.subject)}">{escape(r.email.subject or "(no subject)")}</b></div>'
        for r in reports[:limit]
    )
    return _wrap(f'<h3>Recent verdicts</h3><div class="iv-recent">{rows}</div>')


def scan_summary(result: ScanResult) -> str:
    counts = ", ".join(
        f'<span class="tag {_TONE[verdict]}">{count} {verdict}</span>'
        for verdict, count in reversed(result.verdicts.items())  # worst first
    )
    failed = f" {result.failed} could not be checked." if result.failed else ""
    checked = result.total - result.failed
    noun = "email" if checked == 1 else "emails"
    return _wrap(
        f'<div class="iv-card"><b>{checked} {noun} checked:</b> {counts}.{failed} '
        '<span class="muted">Select a row below to see why.</span></div>'
    )


def error(message: str) -> str:
    return _wrap(
        f'<div class="iv-error"><b class="bad">Triage could not finish</b><br>'
        f"{escape(message)}</div>"
    )


def simulated_note() -> str:
    return _wrap(
        '<div class="iv-note">Sample email: the message is fictional and the reputation '
        "data is simulated.</div>"
    )


# --- Report -------------------------------------------------------------------


def banner(report: TriageReport, scoring: ScoringConfig | None = None) -> str:
    ai = report.ai
    ai_score = f"{ai.confidence}%" if ai else "n/a"
    ai_verdict = escape(ai.verdict) if ai else "No AI verdict"
    review = ". Analyst review advised" if report.needs_review else ""
    return _wrap(
        f'<div class="iv-verdict sev-{_TONE[report.verdict]}">'
        f'<div><div class="word">{escape(report.verdict)}</div>'
        f'<div class="kind">{escape(report.category)}{review}</div>'
        f"<p>{escape(report.executive_summary)}</p></div>"
        f'<div><div class="iv-scores"><div><span>Rule score</span><b>{report.rule.score}/100</b></div>'
        f"<div><span>AI confidence</span><b>{ai_score}</b><span>{ai_verdict}</span></div></div>"
        f"{meter(report.rule.score, scoring)}</div></div>"
    )


def evidence(report: TriageReport) -> str:
    mail, auth = report.email, report.auth
    facts = [
        ("Subject", escape(mail.subject or "(no subject)")),
        ("From", escape(mail.sender)),
        ("Reply-To", escape(mail.reply_to or "Not set")),
        ("Sending IP", escape(mail.sender_ip or "Internal only")),
    ]
    checks = [("SPF", _tag(auth.spf)), ("DKIM", _tag(auth.dkim)), ("DMARC", _tag(auth.dmarc))]
    basis = [("Verdict basis", escape(report.verdict_basis))]
    if report.ai:
        usage = report.ai.usage
        cost = "price not configured" if usage.cost_usd is None else f"${usage.cost_usd:.5f}"
        tokens = usage.input_tokens + usage.output_tokens
        basis.append(("AI cost", f"{cost}, {tokens:,} tokens, {escape(usage.model)}"))
    else:
        basis.append(("AI", escape(report.ai_status)))
    basis.append(("Report ID", f'<span class="mono">{escape(report.report_id)}</span>'))

    def cells(items: list[tuple[str, str]], css: str = "iv-facts") -> str:
        body = "".join(f"<div><dt>{name}</dt><dd>{value}</dd></div>" for name, value in items)
        return f'<dl class="{css}">{body}</dl>'

    hits = (
        f'<ul class="iv-hits">{_hits(report)}</ul>'
        if report.heuristics
        else '<p class="muted">No rule fired.</p>'
    )
    return _wrap(
        f'<div class="iv-stack">{_card("Message", cells(facts) + cells(checks, "iv-auth"))}<div class="iv-two">'
        f'{_card("Why this verdict", hits)}<div class="iv-stack">'
        f'{_card("Analysis", f"<p>{escape(report.explanation)}</p>")}'
        f'{_card("How it was decided", cells(basis))}</div></div></div>'
    )


def indicators(report: TriageReport) -> str:
    if not report.iocs:
        return _wrap(_card("Indicators", '<p class="muted">No external indicators were found.</p>'))
    rows = (
        (
            escape(ioc.type),
            f'<span class="mono">{escape(ioc.value)}</span>',
            escape(ioc.context),
            _tag(ioc.reputation),
            "<br>".join(f"{escape(i.source)}: {escape(i.detail)}" for i in ioc.intel)
            or '<span class="muted">No lookup</span>',
            "<b>Recommended</b>" if ioc.recommend_block else '<span class="muted">No</span>',
        )
        for ioc in report.iocs
    )
    table = _table(("Type", "Indicator", "Seen as", "Reputation", "Sources", "Block?"), rows)
    return _wrap(_card("Indicators, defanged so they cannot be clicked", table))


def response(report: TriageReport) -> str:
    techniques = (
        _table(
            ("ID", "Technique", "Tactic", "Evidence"),
            (tuple(map(escape, (t.id, t.name, t.tactic, t.rationale))) for t in report.techniques),
        )
        if report.techniques
        else '<p class="muted">No techniques mapped.</p>'
    )
    return _wrap(
        f'<div class="iv-two">{_card(f"MITRE ATT&amp;CK {ATTACK_VERSION}", techniques)}'
        f'<div class="iv-stack">{_card("Recommended actions", _list(report.recommended_actions, "ol"))}'
        f'{_card("Already done by the tool", _list(report.actions_taken))}</div></div>'
    )


# --- Dashboard ----------------------------------------------------------------


def empty_dashboard() -> str:
    return _wrap(
        _card(
            "Nothing triaged yet",
            '<p class="muted">Triage an email or check your inbox, and the results appear here.</p>',
        )
    )


def kpis(metrics: Metrics) -> str:
    cards = (
        ("Emails triaged", str(metrics.processed), ""),
        ("Malicious", str(metrics.malicious), "bad" if metrics.malicious else ""),
        ("Indicators to block", str(metrics.iocs_to_block), ""),
        ("Average triage time", format_duration(metrics.mean_triage_seconds), ""),
        ("AI spend", f"${metrics.ai_cost_usd:.4f}" if metrics.ai_cost_usd else "$0", ""),
    )
    body = "".join(
        f'<div><span>{label}</span><b class="{css}">{value}</b></div>'
        for label, value, css in cards
    )
    return _wrap(f'<div class="iv-kpis">{body}</div>')


def verdict_mix(metrics: Metrics) -> str:
    parts = (
        (Verdict.MALICIOUS, metrics.malicious, "malicious"),
        (Verdict.SUSPICIOUS, metrics.suspicious, "suspicious"),
        (Verdict.CLEAN, metrics.clean, "clean"),
    )
    segments = "".join(
        f'<div title="{name}: {count}" style="flex:{count};background:var(--{token})"></div>'
        for name, count, token in parts
        if count
    )
    legend = "".join(
        f'<span><i style="background:var(--{token})"></i>{name} {count}</span>'
        for name, count, token in parts
    )
    return f'<div class="iv-mix">{segments}</div><div class="iv-legend">{legend}</div>'


def score_histogram(reports: Sequence[TriageReport], scoring: ScoringConfig | None = None) -> str:
    """Emails per 5-point score band, coloured by the rule verdict for that band."""
    scoring = scoring or ScoringConfig()
    counts = Counter(min(r.rule.score, 99) // 5 for r in reports)
    peak = max(counts.values(), default=1)
    bars = []
    for band in range(20):
        low, high = band * 5, 100 if band == 19 else band * 5 + 4
        colour = "clean"
        if low >= scoring.malicious_threshold:
            colour = "malicious"
        elif low >= scoring.suspicious_threshold:
            colour = "suspicious"
        count = counts[band]
        noun = "email" if count == 1 else "emails"
        bar = (
            f'<i style="height:{100 * count / peak:.0f}%;background:var(--{colour})"></i>'
            if count
            else ""
        )
        bars.append(f'<div title="Score {low} to {high}: {count} {noun}">{bar}</div>')
    return (
        f'<div class="iv-hist" role="img" aria-label="Emails by rule score. The history table '
        f'lists every score.">{"".join(bars)}</div>'
        '<div class="iv-axis"><span>0</span><span>Rule score</span><span>100</span></div>'
    )


def _ranked(title: str, counts: Counter[str], empty: str, limit: int = 5) -> str:
    """How many emails each name applies to, as a ranked bar list."""
    ranked = sorted(counts.items(), key=lambda item: (-item[1], item[0]))[:limit]
    if not ranked:
        return _card(title, f'<p class="muted">{empty}</p>')
    peak = ranked[0][1]
    return _card(
        title,
        "".join(
            f'<div class="iv-bar" title="{escape(name)}: {count} emails"><span>{escape(name)}</span>'
            f'<span class="num">{count}</span><div class="track">'
            f'<div class="fill" style="width:{100 * count / peak:.0f}%"></div></div></div>'
            for name, count in ranked
        ),
    )


def top_rules(reports: Sequence[TriageReport]) -> str:
    counts = Counter(title for r in reports for title in {hit.title for hit in r.heuristics})
    return _ranked("Most frequent findings", counts, "No rule has fired yet.")


def top_techniques(reports: Sequence[TriageReport]) -> str:
    counts = Counter(
        f"{i} {name}"
        for r in reports
        for i, name in {(t.id, t.name.rpartition(": ")[2]) for t in r.techniques}
    )
    return _ranked("ATT&amp;CK techniques", counts, "No technique has been mapped yet.")


def charts(
    reports: Sequence[TriageReport], metrics: Metrics, scoring: ScoringConfig | None = None
) -> str:
    verdicts = _card("Verdicts", verdict_mix(metrics) + score_histogram(reports, scoring))
    return _wrap(
        f'<div class="iv-charts">{verdicts}{top_rules(reports)}{top_techniques(reports)}</div>'
    )


def verdict_colour(verdict: str) -> str:
    """Cell style for the history table, which is not HTML."""
    return f"color: {theme.DARK[verdict.lower()]}; font-weight: 650"


def _intel_label(report: TriageReport) -> str:
    if report.simulated_intel:
        return "Simulated"
    return "Live" if any(ioc.intel for ioc in report.iocs) else "None"


def history_rows(reports: Sequence[TriageReport]) -> list[dict[str, object]]:
    """Rows for the interactive history table."""
    return [
        {
            "Verdict": str(report.verdict),
            "Rule score": report.rule.score,
            "From": report.email.sender,
            "Subject": report.email.subject,
            "Category": str(report.category),
            "AI": f"{report.ai.verdict} {report.ai.confidence}%" if report.ai else "n/a",
            "Intel": _intel_label(report),
            "Time (UTC)": report.generated_at.strftime("%Y-%m-%d %H:%M:%S"),
            "Report ID": report.report_id,
        }
        for report in reports
    ]


def sandboxed(html: str) -> str:
    """Wrap a page in a frame that cannot run scripts or reach the app around it."""
    return (
        f'<iframe sandbox="" srcdoc="{escape(html, quote=True)}" '
        'style="position:fixed;inset:0;width:100%;height:100%;border:0"></iframe>'
    )


def section_title(text: str, hint: str = "") -> str:
    note = (
        f' <span class="muted" style="font-size:14px;font-weight:450;margin-left:8px">{escape(hint)}</span>'
        if hint
        else ""
    )
    return _wrap(f'<h3 style="margin:0;font-size:19px">{escape(text)}{note}</h3>')
