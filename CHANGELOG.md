# Changelog

This project follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and [Semantic Versioning](https://semver.org).

## [Unreleased]

### Added

- Paste an email's source straight into the dashboard
- Check the newest emails in an IMAP inbox, read-only, with an app password
- Landing page that shows a real triage of a sample email
- Score meter, score distribution and ATT&CK technique charts
- Filter the triage history to emails that need attention

### Changed

- The dashboard is now three views (Home, Triage, Dashboard) that adapt to phones, tablets and desktops
- Requires Streamlit 1.68 or later

## [1.0.0] - 2026-12-04

### Added

- `.eml` parser for headers, authentication results, hidden links and attachments
- 16 explainable heuristic rules and a 0 to 100 risk score
- VirusTotal, AbuseIPDB and URLhaus lookups with caching and rate limits
- AI verdict through the Anthropic API or any OpenAI-compatible endpoint, with token cost per email
- One-page incident report in HTML, PDF, Markdown and JSON
- Command line, Streamlit dashboard and one-command demo
- Five fictional sample emails with simulated reputation data

### Security

- Crafted or corrupted emails cannot stall or crash a triage run (regression and fuzz tests)

[1.0.0]: https://github.com/vighs08/AI-Phishing-Triage-Bot/releases/tag/v1.0.0
