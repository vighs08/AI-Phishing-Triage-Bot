"""Pure functions that turn data into HTML. Every dynamic value is escaped here."""

from __future__ import annotations

from collections import Counter
from collections.abc import Iterable, Sequence
from html import escape

from inboxverdict import PRODUCT_NAME, TAGLINE, theme
from inboxverdict.mailbox import ScanResult
from inboxverdict.models import TriageReport, Verdict, format_duration
from inboxverdict.store import Metrics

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

CSS = f"""<style>
:root{{{theme.css_variables(theme.DARK)}}}
[data-testid="stHeader"],[data-testid="stToolbar"],footer{{display:none}}
.block-container{{max-width:1720px;padding:1.4rem 2.4rem 2rem}}
[class*="st-key-card"]{{background:var(--surface)}}
[data-testid^="stBaseButton-primary"]:enabled{{background:var(--accent);border-color:var(--accent);color:var(--bg)}}
[data-testid^="stBaseButton-primary"]:enabled p{{font-weight:650}}
.iv{{color:var(--text);font-size:15px;line-height:1.5}}
.iv *{{box-sizing:border-box}}
.iv .muted{{color:var(--muted)}}
.iv .mono{{font-family:{theme.MONO_STACK};font-size:.9em;overflow-wrap:anywhere}}
.iv h3{{font-size:16px;font-weight:650;margin:0 0 10px;padding:0;color:var(--text)}}
.iv-head{{display:flex;align-items:center;gap:14px}}
.iv-head img{{flex:none}}
.iv-head b{{font-size:25px;font-weight:750;letter-spacing:-.02em;line-height:1.15;display:block}}
.iv-chips{{margin-left:auto;display:flex;gap:22px;font-size:14px}}
.iv-chips i{{display:inline-block;width:8px;height:8px;border-radius:50%;margin-right:7px;background:var(--muted)}}
.iv-chips i.on{{background:var(--accent)}}
.iv-kpis{{display:grid;grid-template-columns:repeat(5,1fr);gap:16px}}
.iv-kpi{{background:var(--surface);border:1px solid var(--border);border-radius:8px;padding:14px 18px}}
.iv-kpi b{{display:block;font-size:32px;font-weight:700;letter-spacing:-.02em;line-height:1.25}}
.iv-kpi span{{color:var(--muted);font-size:14px}}
.iv .bad{{color:var(--malicious)}}.iv .warn{{color:var(--suspicious)}}.iv .good{{color:var(--clean)}}
.iv .tag{{font-weight:650;white-space:nowrap}}
.iv-banner{{display:grid;grid-template-columns:auto 1fr auto;gap:28px;align-items:center;border:1px solid var(--sev);border-radius:8px;padding:18px 22px;background:var(--surface)}}
.iv-banner.sev-bad{{--sev:var(--malicious)}}.iv-banner.sev-warn{{--sev:var(--suspicious)}}.iv-banner.sev-good{{--sev:var(--clean)}}
.iv-banner,.iv-banner p{{color:var(--text)}}
.iv-banner p{{margin:0;max-width:75ch}}
.iv-verdict{{font-size:34px;font-weight:800;letter-spacing:-.025em;line-height:1.1;color:var(--sev)}}
.iv-scores{{display:flex;gap:28px;text-align:right;white-space:nowrap}}
.iv-scores b{{display:block;font-size:28px;line-height:1.2}}
.iv table{{width:100%;border-collapse:collapse;font-size:14.5px}}
.iv th{{text-align:left;font-weight:600;color:var(--muted);background:var(--raised);padding:7px 12px;border:0}}
.iv td{{padding:8px 12px;border:0;border-bottom:1px solid var(--border);vertical-align:top}}
.iv td.n,.iv th.n{{text-align:right;font-variant-numeric:tabular-nums}}
.iv td.k{{color:var(--muted);white-space:nowrap;width:1%}}
.iv-two{{display:grid;grid-template-columns:1fr 1fr;gap:28px}}
.iv ul,.iv ol{{margin:0;padding-left:1.3em}}.iv li{{margin:0 0 5px;font-size:15px}}
.iv-mix{{display:flex;gap:2px;height:14px;margin-bottom:10px}}
.iv-mix div{{border-radius:3px;min-width:4px}}
.iv-legend{{display:flex;gap:18px;font-size:14px;flex-wrap:wrap}}
.iv-legend i{{display:inline-block;width:10px;height:10px;border-radius:2px;margin-right:6px}}
.iv-bar{{display:grid;grid-template-columns:1fr 28px;gap:2px 10px;font-size:14px;margin-bottom:8px;align-items:center}}
.iv-bar .track{{grid-column:1;height:8px}}
.iv-bar .fill{{height:100%;background:var(--accent);border-radius:0 4px 4px 0}}
.iv-bar .num{{text-align:right;font-variant-numeric:tabular-nums;grid-column:2;grid-row:1/3}}
.iv-paste{{display:flex;align-items:center;gap:14px}}
.iv-paste b{{display:block;font-size:19px}}
.st-key-card_paste textarea{{font-family:{theme.MONO_STACK};font-size:13.5px}}
.iv-scan{{border:1px solid var(--border);border-radius:8px;padding:12px 18px;background:var(--surface)}}
.iv-note{{border:1px dashed var(--suspicious);color:var(--suspicious);border-radius:6px;padding:7px 14px;font-weight:600;font-size:14px}}
.iv-error{{border:1px solid var(--malicious);border-radius:8px;padding:16px 20px;background:var(--surface)}}
@media(max-width:1100px){{.iv-kpis{{grid-template-columns:1fr 1fr}}.iv-two,.iv-banner{{grid-template-columns:1fr}}.iv-chips{{display:none}}.iv-scores{{text-align:left}}}}
</style>"""


def _wrap(body: str) -> str:
    return f'<div class="iv">{body}</div>'


def _tag(value: str) -> str:
    return f'<span class="tag {_TONE.get(value, "muted")}">{escape(value)}</span>'


def _table(headers: Sequence[str], rows: Iterable[Sequence[str]], numeric: str = "") -> str:
    """Cells must already be escaped."""
    classes = [' class="n"' if header == numeric else "" for header in headers]
    head = "".join(f"<th{c}>{h}</th>" for h, c in zip(headers, classes, strict=True))
    body = "".join(
        "<tr>" + "".join(f"<td{c}>{v}</td>" for v, c in zip(row, classes, strict=True)) + "</tr>"
        for row in rows
    )
    return f"<table><thead><tr>{head}</tr></thead><tbody>{body}</tbody></table>"


def _list(items: Sequence[str], tag: str = "ul") -> str:
    return f"<{tag}>{''.join(f'<li>{escape(item)}</li>' for item in items)}</{tag}>"


def header(ai_label: str | None, intel_sources: int) -> str:
    ai = f"AI: {escape(ai_label)}" if ai_label else "AI: no API key"
    intel = (
        f"Threat intel: {intel_sources} of 3 sources"
        if intel_sources
        else "Threat intel: no API keys"
    )
    return _wrap(
        f'<div class="iv-head">{theme.logo_image(42)}<div><b>{PRODUCT_NAME}</b>'
        f'<span class="muted">{TAGLINE}</span></div><div class="iv-chips muted">'
        f'<span><i class="{"on" if ai_label else ""}"></i>{ai}</span>'
        f'<span><i class="{"on" if intel_sources else ""}"></i>{intel}</span></div></div>'
    )


def kpis(metrics: Metrics) -> str:
    tone = "bad" if metrics.malicious else ""
    cards = (
        ("Alerts processed", str(metrics.processed), ""),
        ("Malicious", str(metrics.malicious), tone),
        ("IOCs recommended for blocking", str(metrics.iocs_to_block), ""),
        ("Mean time to triage (tool)", format_duration(metrics.mean_triage_seconds), ""),
        ("AI spend", f"${metrics.ai_cost_usd:.4f}" if metrics.ai_cost_usd else "$0", ""),
    )
    body = "".join(
        f'<div class="iv-kpi"><span>{label}</span><b class="{css}">{value}</b></div>'
        for label, value, css in cards
    )
    return _wrap(f'<div class="iv-kpis">{body}</div>')


def paste_intro() -> str:
    return _wrap(
        f'<div class="iv-paste">{theme.logo_image(40)}<div><b>Paste a suspicious email</b>'
        '<span class="muted">Paste the full source, including the headers. You can also upload a '
        ".eml file or pick a sample on the left.</span></div></div>"
    )


def inbox_intro(host: str, folder: str) -> str:
    return _wrap(
        f'<div class="iv-paste">{theme.logo_image(40)}<div><b>Check my inbox</b>'
        f'<span class="muted">Reads the newest emails in {escape(folder)} at {escape(host)}. '
        "Read-only: nothing is deleted, moved or marked as read.</span></div></div>"
    )


def scan_summary(result: ScanResult) -> str:
    counts = ", ".join(
        f'<span class="tag {_TONE[verdict]}">{count} {verdict}</span>'
        for verdict, count in reversed(result.verdicts.items())  # worst first
    )
    failed = f" {result.failed} could not be checked." if result.failed else ""
    checked = result.total - result.failed
    noun = "email" if checked == 1 else "emails"
    return _wrap(
        f'<div class="iv-scan"><b>{checked} {noun} checked:</b> {counts}.{failed} '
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


def banner(report: TriageReport) -> str:
    ai = report.ai
    ai_score = f"{ai.confidence}%" if ai else "n/a"
    ai_verdict = escape(ai.verdict) if ai else "No AI verdict"
    review = '<span class="muted">Analyst review advised</span>' if report.needs_review else ""
    return _wrap(
        f'<div class="iv-banner sev-{_TONE[report.verdict]}">'
        f'<div><div class="iv-verdict">{escape(report.verdict)}</div>{review}</div>'
        f"<div><b>{escape(report.category)}</b><p>{escape(report.executive_summary)}</p></div>"
        f'<div class="iv-scores"><div><span class="muted">Rule score</span>'
        f'<b>{report.rule.score}/100</b><span class="muted">{escape(report.rule.verdict)}</span></div>'
        f'<div><span class="muted">AI confidence</span><b>{ai_score}</b>'
        f'<span class="muted">{ai_verdict}</span></div></div></div>'
    )


def evidence(report: TriageReport) -> str:
    mail, auth = report.email, report.auth
    facts = [
        ("Subject", escape(mail.subject)),
        ("From", escape(mail.sender)),
        ("Reply-To", escape(mail.reply_to or "Not set")),
        ("Sending IP", escape(mail.sender_ip or "Internal only")),
        ("SPF, DKIM, DMARC", ", ".join(map(_tag, (auth.spf, auth.dkim, auth.dmarc)))),
        ("Verdict basis", escape(report.verdict_basis)),
    ]
    if report.ai:
        usage = report.ai.usage
        cost = "price not configured" if usage.cost_usd is None else f"${usage.cost_usd:.5f}"
        facts.append(
            (
                "AI cost",
                f"{cost}, {usage.input_tokens + usage.output_tokens:,} tokens, {escape(usage.model)}",
            )
        )
    else:
        facts.append(("AI", escape(report.ai_status)))
    rows = "".join(f'<tr><td class="k">{k}</td><td>{v}</td></tr>' for k, v in facts)
    hits = (
        _table(
            ("Finding", "Evidence", "Points"),
            ((escape(h.title), escape(h.evidence), str(h.points)) for h in report.heuristics),
            numeric="Points",
        )
        if report.heuristics
        else '<p class="muted">No rule fired.</p>'
    )
    return _wrap(
        f'<div class="iv-two"><div><h3>Message</h3><table>{rows}</table></div>'
        f"<div><h3>Heuristic findings</h3>{hits}</div></div>"
        f'<h3 style="margin-top:20px">Analysis</h3><p style="max-width:95ch">{escape(report.explanation)}</p>'
    )


def indicators(report: TriageReport) -> str:
    if not report.iocs:
        return _wrap('<p class="muted">No external indicators were found.</p>')
    rows = (
        (
            escape(ioc.type),
            f'<span class="mono">{escape(ioc.value)}</span>',
            escape(ioc.context),
            _tag(ioc.reputation),
            "<br>".join(f"{escape(i.source)}: {escape(i.detail)}" for i in ioc.intel)
            or '<span class="muted">No lookup</span>',
            "Recommended" if ioc.recommend_block else "No",
        )
        for ioc in report.iocs
    )
    return _wrap(
        _table(("Type", "Indicator (defanged)", "Seen as", "Reputation", "Sources", "Block?"), rows)
    )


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
        f'<div class="iv-two"><div><h3>MITRE ATT&amp;CK</h3>{techniques}</div>'
        f"<div><h3>Recommended actions</h3>{_list(report.recommended_actions, 'ol')}"
        f'<h3 style="margin-top:18px">Already done by the tool</h3>{_list(report.actions_taken)}'
        "</div></div>"
    )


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
    return _wrap(
        f'<h3>Verdicts</h3><div class="iv-mix">{segments}</div><div class="iv-legend">{legend}</div>'
    )


def top_rules(reports: Sequence[TriageReport], limit: int = 5) -> str:
    """How many emails each rule fired on, as a ranked bar list."""
    counts = Counter(title for r in reports for title in {hit.title for hit in r.heuristics})
    ranked = sorted(counts.items(), key=lambda item: (-item[1], item[0]))[:limit]
    if not ranked:
        return _wrap('<h3>Most frequent findings</h3><p class="muted">No rule has fired yet.</p>')
    peak = ranked[0][1]
    bars = "".join(
        f'<div class="iv-bar" title="{escape(title)}: {count} emails"><span>{escape(title)}</span>'
        f'<div class="track"><div class="fill" style="width:{100 * count / peak:.0f}%"></div></div>'
        f'<span class="num">{count}</span></div>'
        for title, count in ranked
    )
    return _wrap(f"<h3>Most frequent findings</h3>{bars}")


def _intel_label(report: TriageReport) -> str:
    if report.simulated_intel:
        return "Simulated"
    return "Live" if any(ioc.intel for ioc in report.iocs) else "None"


def history_rows(reports: Sequence[TriageReport]) -> list[dict[str, object]]:
    """Rows for the interactive history table."""
    return [
        {
            "Time (UTC)": report.generated_at.strftime("%Y-%m-%d %H:%M:%S"),
            "Verdict": str(report.verdict),
            "Rule score": report.rule.score,
            "AI": f"{report.ai.verdict} {report.ai.confidence}%" if report.ai else "n/a",
            "Category": str(report.category),
            "From": report.email.sender,
            "Subject": report.email.subject,
            "Intel": _intel_label(report),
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
    note = f' <span class="muted" style="font-size:14px">{escape(hint)}</span>' if hint else ""
    return _wrap(f'<h3 style="margin:0">{escape(text)}{note}</h3>')
