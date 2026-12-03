"""InboxVerdict dashboard: streamlit run app.py"""

from __future__ import annotations

import logging
import os
from pathlib import Path

import streamlit as st

from inboxverdict import PRODUCT_NAME, theme
from inboxverdict.config import CONFIG_ENV_VAR, AppConfig, load_config
from inboxverdict.errors import InboxVerdictError
from inboxverdict.log import configure_logging
from inboxverdict.models import TriageReport
from inboxverdict.parser.eml import pasted_source
from inboxverdict.pipeline import TriagePipeline
from inboxverdict.report import render_html, render_json, render_markdown, render_pdf
from inboxverdict.report.pdf import find_browser
from inboxverdict.store import History, compute_metrics
from inboxverdict.ui import components as ui

ROOT = Path(__file__).resolve().parent
SAMPLES = ROOT / "samples"
logger = logging.getLogger("inboxverdict.app")

st.set_page_config(page_title=PRODUCT_NAME, page_icon=theme.standalone_logo(), layout="wide")


def run_triage(raw: bytes, name: str, config: AppConfig, history: History, sample: bool) -> None:
    """Triage one email and remember the report or a friendly error."""
    st.session_state.pop("error", None)
    st.session_state.pop("report", None)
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


def intake(config: AppConfig, history: History) -> None:
    with st.container(border=True, key="card_intake"):
        st.html(ui.section_title("Triage an email"))
        upload = st.file_uploader("Email file (.eml)", type=["eml"])
        if st.button("Triage upload", type="primary", width="stretch", disabled=upload is None):
            assert upload is not None  # noqa: S101 - the button is disabled without a file
            run_triage(upload.getvalue(), upload.name, config, history, sample=False)
            st.rerun()
        names = [path.name for path in sorted(SAMPLES.glob("*.eml"))]
        if not names:
            return
        choice = st.selectbox("Or use a fictional sample", names)
        if st.button("Triage sample", type="primary", width="stretch"):
            run_triage((SAMPLES / choice).read_bytes(), choice, config, history, sample=True)
            st.rerun()


def paste_box(config: AppConfig, history: History) -> None:
    with st.container(border=True, key="card_paste"):
        st.html(ui.paste_intro())
        with st.form("paste_form", border=False):
            text = st.text_area(
                "Email source",
                key="pasted_email",
                height=330,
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


def close_report() -> None:
    st.session_state.pop("report", None)


def downloads(report: TriageReport, config: AppConfig) -> None:
    stem, html = Path(report.email.source_name).stem, render_html(report)
    browser = config.report.browser_path
    columns = st.columns(4)
    can_print = find_browser(browser) is not None
    columns[0].download_button(
        "Download PDF",
        lambda: render_pdf(html, browser),  # printed only when requested
        f"{stem}.pdf",
        "application/pdf",
        type="primary",
        width="stretch",
        on_click="ignore",
        disabled=not can_print,
        help=None if can_print else "PDF export needs Chrome, Chromium or Edge.",
    )
    others = (
        ("HTML", html, "html", "text/html"),
        ("Markdown", render_markdown(report), "md", "text/markdown"),
        ("JSON", render_json(report), "json", "application/json"),
    )
    for column, (label, data, extension, mime) in zip(columns[1:], others, strict=True):
        column.download_button(
            label, data, f"{stem}.{extension}", mime, width="stretch", on_click="ignore"
        )


def show_report(report: TriageReport, config: AppConfig) -> None:
    if report.simulated_intel:
        st.html(ui.simulated_note())
    st.html(ui.banner(report))
    downloads(report, config)
    evidence, indicators, response, full = st.tabs(
        ["Evidence", f"Indicators ({len(report.iocs)})", "ATT&CK and response", "Incident report"]
    )
    evidence.html(ui.evidence(report))
    indicators.html(ui.indicators(report))
    response.html(ui.response(report))
    with full:
        st.iframe(ui.sandboxed(render_html(report)), height=900)


def show_history(reports: list[TriageReport], history: History) -> None:
    title, action = st.columns([6, 1], vertical_alignment="bottom")
    title.html(ui.section_title("Triage history", "Select a row to reopen its report."))
    with action.popover("Clear history", width="stretch"):
        st.write("This deletes every stored report.")
        if st.button("Delete all", type="primary"):
            history.clear()
            for key in ("report", "history_table"):
                st.session_state.pop(key, None)
            st.rerun()

    def reopen() -> None:
        rows = st.session_state.history_table["selection"]["rows"]
        if rows:
            st.session_state.report = reports[rows[0]]
            st.session_state.pop("error", None)

    st.dataframe(
        ui.history_rows(reports),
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
            "Subject": st.column_config.TextColumn(width=360),
        },
    )


def main() -> None:
    st.html(ui.CSS)
    try:
        config = load_config(Path(os.environ.get(CONFIG_ENV_VAR, ROOT / "config.yaml")))
        configure_logging(config.logging.level, config.logging.json_format)
        history = History(config.storage.history_path)
    except (InboxVerdictError, OSError) as exc:
        st.html(ui.error(f"{PRODUCT_NAME} could not start. {exc}"))
        st.stop()

    secrets = config.secrets
    has_ai = config.ai.enabled and (
        secrets.anthropic if config.ai.provider == "anthropic" else True
    )
    sources = sum(bool(k) for k in (secrets.virustotal, secrets.abuseipdb, secrets.urlhaus))
    st.html(ui.header(config.ai.model if has_ai else None, sources))

    reports = history.recent()
    metrics = compute_metrics(reports)
    st.html(ui.kpis(metrics))

    side, main_area = st.columns([1, 3.4], gap="medium")
    with side:
        intake(config, history)
        if reports:
            with st.container(border=True, key="card_verdicts"):
                st.html(ui.verdict_mix(metrics))
            with st.container(border=True, key="card_rules"):
                st.html(ui.top_rules(reports))
    with main_area:
        if message := st.session_state.get("error"):
            st.html(ui.error(message))
        if report := st.session_state.get("report"):
            st.button("Paste another email", on_click=close_report)
            show_report(report, config)
        else:
            paste_box(config, history)
        if reports:
            show_history(reports, history)


main()
