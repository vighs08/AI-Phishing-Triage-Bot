"""InboxVerdict dashboard: streamlit run app.py"""

from __future__ import annotations

import logging
import os
from pathlib import Path

import pandas as pd
import streamlit as st

from inboxverdict import PRODUCT_NAME, theme
from inboxverdict.config import CONFIG_ENV_VAR, AppConfig, load_config
from inboxverdict.errors import InboxVerdictError
from inboxverdict.log import configure_logging
from inboxverdict.mailbox import scan_mailbox
from inboxverdict.models import TriageReport, Verdict
from inboxverdict.parser.eml import pasted_source
from inboxverdict.pipeline import TriagePipeline
from inboxverdict.report import render_html, render_json, render_markdown, render_pdf
from inboxverdict.report.pdf import find_browser
from inboxverdict.store import History, compute_metrics
from inboxverdict.ui import components as ui

ROOT = Path(__file__).resolve().parent
SAMPLES = ROOT / "samples"
HOME, TRIAGE, DASHBOARD = "home", "triage", "dashboard"
VIEWS = {HOME: "Home", TRIAGE: "Triage", DASHBOARD: "Dashboard"}
PASTE, UPLOAD, INBOX, SAMPLE = "Paste an email", "Upload a file", "Check my inbox", "Try a sample"
SAMPLE_TITLES = {
    "01_credential_phish.eml": ("Fake bank login", "A lookalike domain asks for a password."),
    "02_malicious_attachment.eml": ("Parcel scam", "A script hides inside a ZIP attachment."),
    "03_ceo_fraud.eml": ("CEO fraud", "A payment request that passes SPF, DKIM and DMARC."),
    "04_clean_newsletter.eml": ("Genuine newsletter", "Harmless, with ordinary tracking links."),
    "05_clean_internal.eml": ("Genuine IT notice", "Harmless, although it sounds urgent."),
}
ALL, FLAGGED = "All", "Needs attention"
logger = logging.getLogger("inboxverdict.app")

st.set_page_config(page_title=PRODUCT_NAME, page_icon=theme.standalone_logo(), layout="wide")


def current_view() -> str:
    view = st.query_params.get("view", HOME)
    return view if view in VIEWS else HOME


def go(view: str) -> None:
    """Switch view. It is kept in the address bar, so a refresh or bookmark returns to it."""
    st.query_params["view"] = view
    st.session_state.visits = st.session_state.get("visits", 0) + 1


def scroll_to_top() -> None:
    """Start each view at its top. The script only changes, and so only runs, after go()."""
    visit = int(st.session_state.get("visits", 0))
    st.html(
        f"<script>/* {visit} */document.querySelector('[data-testid=\"stMain\"]')"
        "?.scrollTo(0, 0)</script>",
        unsafe_allow_javascript=True,
    )


def run_triage(raw: bytes, name: str, config: AppConfig, history: History, sample: bool) -> None:
    """Triage one email and remember the report or a friendly error."""
    for key in ("error", "report", "scan"):
        st.session_state.pop(key, None)
    with st.status(f"Triaging {name}", expanded=True) as status:
        try:
            pipeline = TriagePipeline(
                config, intel_fixtures=SAMPLES / "intel_fixtures.json" if sample else None
            )
            report = pipeline.triage(raw, name, progress=st.write)
            history.save(report)
            st.session_state.report = report
            status.update(label="Triage complete", state="complete", expanded=False)
        except InboxVerdictError as exc:
            st.session_state.error = str(exc)
        except Exception:
            logger.exception("unexpected_error")
            st.session_state.error = (
                "Something unexpected went wrong. The details are in the application log."
            )


def upload_box(config: AppConfig, history: History) -> None:
    with st.container(border=True, key="card_upload"):
        st.html(
            ui.intro(
                "Upload a suspicious email",
                "Download the email from your mail app as an .eml file. Do not forward it: "
                "forwarding replaces the original headers.",
            )
        )
        upload = st.file_uploader("Email file (.eml)", type=["eml"])
        if st.button("Triage upload", type="primary", width="stretch", disabled=upload is None):
            assert upload is not None  # noqa: S101 - the button is disabled without a file
            run_triage(upload.getvalue(), upload.name, config, history, sample=False)
            st.rerun()


def sample_box(config: AppConfig, history: History) -> None:
    names = [path.name for path in sorted(SAMPLES.glob("*.eml"))]
    with st.container(border=True, key="card_sample"):
        st.html(
            ui.intro(
                "Try a fictional sample",
                "Every sender, brand and domain is invented, and the reputation data is simulated.",
            )
        )
        choice = st.radio(
            "Sample",
            names,
            format_func=lambda name: SAMPLE_TITLES.get(name, (name, ""))[0],
            captions=[SAMPLE_TITLES.get(name, (name, ""))[1] for name in names],
            key="sample",
            label_visibility="collapsed",
        )
        if st.button("Triage sample", type="primary", width="stretch", disabled=choice is None):
            assert choice is not None  # noqa: S101 - the button is disabled without a sample
            run_triage((SAMPLES / choice).read_bytes(), choice, config, history, sample=True)
            st.rerun()


def paste_box(config: AppConfig, history: History) -> None:
    with st.container(border=True, key="card_paste"):
        st.html(
            ui.intro("Paste a suspicious email", "Paste the full source, including the headers.")
        )
        with st.form("paste_form", border=False):
            text = st.text_area(
                "Email source",
                key="pasted_email",
                height=300,
                placeholder="Received: from ...\nFrom: ...\nSubject: ...\n\nMessage body",
            )
            submitted = st.form_submit_button("Triage email", type="primary", width="stretch")
        with st.expander("How do I copy the full source?"):
            st.markdown(
                "- **Gmail:** open the email, select the three dots, **Show original**, then "
                "**Copy to clipboard**.\n"
                "- **Outlook on the web:** open the email, select the three dots, **View**, then "
                "**View message source**.\n"
                "- **Large attachments:** download the email and upload the `.eml` file instead."
            )
        if not submitted:
            return
        try:
            raw = pasted_source(text)
        except InboxVerdictError as exc:
            st.session_state.error = str(exc)
        else:
            run_triage(raw, "pasted-email.eml", config, history, sample=False)
        st.rerun()


def inbox_box(config: AppConfig, history: History) -> None:
    secrets = config.secrets
    saved = secrets.mailbox_address and secrets.mailbox_password
    keys = (
        secrets.anthropic,
        secrets.openai,
        secrets.virustotal,
        secrets.abuseipdb,
        secrets.urlhaus,
    )
    has_keys = any(keys)
    with st.container(border=True, key="card_inbox"):
        st.html(
            ui.intro(
                "Check my inbox",
                f"Reads the newest emails in {config.mailbox.folder} at {config.mailbox.host}. "
                "Read-only: nothing is deleted, moved or marked as read.",
            )
        )
        with st.form("inbox_form", border=False):
            if secrets.mailbox_address and secrets.mailbox_password:
                address = secrets.mailbox_address.get_secret_value()
                password = secrets.mailbox_password.get_secret_value()
                st.write("Using the mailbox login saved in `.env`.")
            else:
                left, right = st.columns(2)
                address = left.text_input("Email address", key="inbox_address") or ""
                password = (
                    right.text_input(
                        "App password",
                        type="password",
                        key="inbox_password",
                        autocomplete="off",
                        help="Not your normal password. It is used for this session and not saved.",
                    )
                    or ""
                )
            limit = st.selectbox("How many of the newest emails?", [25, 50, 100, 250, 500], index=1)
            external = has_keys and st.checkbox(
                "Also use my API keys (slower)",
                help="Sends links, domains, IPs and file hashes to the threat intel services, and "
                "structured findings to the AI provider, for every email checked. The AI is paid "
                "per email.",
            )
            submitted = st.form_submit_button("Check inbox", type="primary", width="stretch")
        if not saved:
            with st.expander("How do I get an app password?"):
                st.markdown(
                    "1. Turn on 2-Step Verification for your Google account.\n"
                    "2. Open [myaccount.google.com/apppasswords]"
                    "(https://myaccount.google.com/apppasswords) and create one.\n"
                    "3. Enter the 16 characters above. Delete the app password there when you "
                    "no longer need it.\n\n"
                    "Other providers: change `mailbox` in `config.yaml`. Outlook.com and "
                    "Microsoft 365 no longer accept app passwords for this."
                )
        if not submitted:
            return
        for key in ("error", "scan"):
            st.session_state.pop(key, None)
        bar = st.progress(0.0, "Connecting")

        def show_progress(done: int, total: int) -> None:
            bar.progress(done / total, f"{done} of {total} emails checked")

        try:
            st.session_state.scan = scan_mailbox(
                config,
                address,
                password,
                limit,
                history.save,
                external=external,
                progress=show_progress,
            )
            st.session_state.history_view = FLAGGED
            go(DASHBOARD)
        except InboxVerdictError as exc:
            st.session_state.error = str(exc)
        st.rerun()


def close_report() -> None:
    st.session_state.pop("report", None)
    go(TRIAGE)


def downloads(report: TriageReport, config: AppConfig) -> None:
    stem, html = Path(report.email.source_name).stem, render_html(report)
    browser = config.report.browser_path
    can_print = find_browser(browser) is not None
    st.download_button(
        "Download PDF",
        lambda: render_pdf(html, browser),  # printed only when requested
        f"{stem}.pdf",
        "application/pdf",
        type="primary",
        on_click="ignore",
        disabled=not can_print,
        help=None if can_print else "PDF export needs Chrome, Chromium or Edge.",
    )
    others = (
        ("HTML", html, "html", "text/html"),
        ("Markdown", render_markdown(report), "md", "text/markdown"),
        ("JSON", render_json(report), "json", "application/json"),
    )
    for label, data, extension, mime in others:
        st.download_button(label, data, f"{stem}.{extension}", mime, on_click="ignore")


def show_report(report: TriageReport, config: AppConfig) -> None:
    if report.simulated_intel:
        st.html(ui.simulated_note())
    st.html(ui.banner(report, config.scoring))
    with st.container(horizontal=True, key="actions"):
        downloads(report, config)
        st.button("Check another email", on_click=close_report, type="tertiary")
    evidence, indicators, response, full = st.tabs(
        ["Evidence", f"Indicators ({len(report.iocs)})", "ATT&CK and response", "Incident report"]
    )
    evidence.html(ui.evidence(report))
    indicators.html(ui.indicators(report))
    response.html(ui.response(report))
    with full:
        st.iframe(ui.sandboxed(render_html(report)), height=900)


def show_history(reports: list[TriageReport], history: History) -> None:
    st.html(ui.section_title("Triage history", "Select a row to open its report."))
    with st.container(horizontal=True, horizontal_alignment="distribute"):
        view = st.segmented_control(
            "Show",
            [ALL, FLAGGED],
            default=None if "history_view" in st.session_state else ALL,
            required=True,
            key="history_view",
            persist_state="session",
            label_visibility="collapsed",
        )
        with st.popover("Clear history"):
            st.write("This deletes every stored report.")
            if st.button("Delete all", type="primary"):
                history.clear()
                for key in ("report", "scan", "history_table"):
                    st.session_state.pop(key, None)
                st.rerun()

    shown = reports
    if view == FLAGGED:
        shown = [r for r in reports if r.verdict is not Verdict.CLEAN]
        shown.sort(key=lambda r: r.rule.score, reverse=True)
        if not shown:
            st.write("Nothing needs attention.")
            return

    def reopen() -> None:
        rows = st.session_state.history_table["selection"]["rows"]
        if rows:
            st.session_state.report = shown[rows[0]]
            st.session_state.pop("error", None)
            go(TRIAGE)

    st.dataframe(
        pd.DataFrame(ui.history_rows(shown)).style.map(ui.verdict_colour, subset=["Verdict"]),
        key="history_table",
        on_select=reopen,
        selection_mode="single-row",
        hide_index=True,
        width="stretch",
        column_config={
            "Rule score": st.column_config.ProgressColumn(
                min_value=0, max_value=100, format="%d", width=130
            ),
            "Verdict": st.column_config.TextColumn(width=100),
            "Category": st.column_config.TextColumn(width=200),
            "From": st.column_config.TextColumn(width=240),
            "Subject": st.column_config.TextColumn(width=360),
        },
    )


def navigation(view: str) -> None:
    st.html(ui.nav_style(view))
    with st.container(
        horizontal=True, horizontal_alignment="distribute", vertical_alignment="center", key="nav"
    ):
        st.html(ui.brand(), width="content")
        with st.container(horizontal=True, width="content", gap="xsmall", wrap=False):
            for name, label in VIEWS.items():
                st.button(label, key=f"nav_{name}", type="tertiary", on_click=go, args=(name,))


def open_sample() -> None:
    st.session_state.pending_sample = next(iter(SAMPLE_TITLES))
    go(TRIAGE)


def home_view(config: AppConfig) -> None:
    example = SAMPLES / next(iter(SAMPLE_TITLES))
    with st.container(key="hero"):
        left, right = st.columns([1.12, 1], gap="large")
    with left:
        st.html(ui.hero())
        with st.container(horizontal=True):
            st.button("Triage an email", key="start", type="primary", on_click=go, args=(TRIAGE,))
            if example.is_file():
                st.button("Open the sample report", key="open_sample", on_click=open_sample)
        st.html(ui.hero_note())
    if example.is_file():
        pipeline = TriagePipeline(
            config, use_ai=False, intel_fixtures=SAMPLES / "intel_fixtures.json"
        )
        report = pipeline.triage(example.read_bytes(), example.name)
        right.html(ui.exhibit(report, config.scoring))
    st.html(ui.landing_details())
    st.button("Start triage", key="start_end", type="primary", on_click=go, args=(TRIAGE,))
    st.html(ui.landing_footer())


def triage_view(config: AppConfig, history: History) -> None:
    name = st.session_state.pop("pending_sample", None)
    if name:
        run_triage((SAMPLES / name).read_bytes(), name, config, history, sample=True)
        st.rerun()
    if report := st.session_state.get("report"):
        st.html(ui.page_title("Triage report"))
        show_report(report, config)
        return

    secrets = config.secrets
    has_ai = config.ai.enabled and (
        secrets.anthropic if config.ai.provider == "anthropic" else True
    )
    sources = sum(bool(k) for k in (secrets.virustotal, secrets.abuseipdb, secrets.urlhaus))
    st.html(ui.page_title("Triage an email"))
    st.html(ui.status_chips(config.ai.model if has_ai else None, sources))
    if message := st.session_state.get("error"):
        st.html(ui.error(message))
    boxes = {PASTE: paste_box, UPLOAD: upload_box, INBOX: inbox_box, SAMPLE: sample_box}
    mode = st.segmented_control(
        "Source",
        list(boxes),
        default=PASTE,
        required=True,
        key="source",
        persist_state="session",
        label_visibility="collapsed",
    )
    with st.container(key="intake"):
        main_area, side = st.columns([2.3, 1], gap="medium")
    with main_area:
        boxes[mode or PASTE](config, history)
    with side, st.container(border=True, key="card_recent"):
        st.html(ui.recent(history.recent(5)))


def dashboard_view(config: AppConfig, history: History) -> None:
    reports = history.recent()
    metrics = compute_metrics(reports)
    st.html(ui.page_title("Dashboard"))
    if not reports:
        st.html(ui.empty_dashboard())
        st.button("Triage an email", key="start", type="primary", on_click=go, args=(TRIAGE,))
        return
    if scan := st.session_state.get("scan"):
        st.html(ui.scan_summary(scan))
    st.html(ui.kpis(metrics))
    st.html(ui.charts(reports, metrics, config.scoring))
    show_history(reports, history)


def main() -> None:
    st.html(ui.CSS)
    try:
        config = load_config(Path(os.environ.get(CONFIG_ENV_VAR, ROOT / "config.yaml")))
        configure_logging(config.logging.level, config.logging.json_format)
        history = History(config.storage.history_path)
    except (InboxVerdictError, OSError) as exc:
        st.html(ui.error(f"{PRODUCT_NAME} could not start. {exc}"))
        st.stop()

    view = current_view()
    navigation(view)
    if view == TRIAGE:
        triage_view(config, history)
    elif view == DASHBOARD:
        dashboard_view(config, history)
    else:
        home_view(config)
    scroll_to_top()


main()
