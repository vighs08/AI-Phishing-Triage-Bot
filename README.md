<p align="center"><img src="docs/banner.png" alt="InboxVerdict: Suspicious email in. Evidence-backed verdict out." width="820"></p>

<p align="center">
  <a href="https://github.com/vighs08/AI-Phishing-Triage-Bot/actions/workflows/ci.yml"><img src="https://github.com/vighs08/AI-Phishing-Triage-Bot/actions/workflows/ci.yml/badge.svg" alt="CI status"></a>
  <img src="https://img.shields.io/badge/python-3.11%20%7C%203.12%20%7C%203.13-38BDF8" alt="Python 3.11 to 3.13">
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-MIT-38BDF8" alt="MIT license"></a>
</p>

**InboxVerdict turns a reported `.eml` file into a one-page incident report: indicators, reputation, ATT&CK mapping, a verdict with its reasoning, and next steps.**

<!-- Replace with docs/demo.gif once recorded. See DEMO_SCRIPT.md. -->
![InboxVerdict landing page with a fictional phishing email and the points each finding adds](docs/screenshots/landing.png)

## The problem

Reported phishing is a steady, repetitive part of an L1 analyst's queue. Each report needs the same steps: read the headers, find where the links really go, hash the attachments, check several reputation sites, decide, and write it up. The steps are mechanical, but a missed one is costly.

InboxVerdict does the mechanical part and shows its evidence, so the analyst can spend their time on the decision.

## Quick start

Needs Python 3.11+ and Chrome, Edge or Chromium for PDF export. No API keys are required.

```bash
git clone https://github.com/vighs08/AI-Phishing-Triage-Bot.git && cd AI-Phishing-Triage-Bot
pip install -r requirements.txt
python demo.py
```

This triages five fictional emails, writes the reports to `out/demo/` and opens one. A virtual environment is recommended.

| Task | Command |
|---|---|
| Open the dashboard, then paste an email, upload one or check your inbox | `streamlit run app.py` |
| Triage one email | `python triage.py samples/01_credential_phish.eml --report out/` |
| Triage a folder | `python triage.py reported/ --report out/` |
| Pipe JSON to a SIEM or SOAR | `python triage.py mail.eml --json` |
| Use the simulated reputation data | add `--demo-intel` (samples only) |
| Run in Docker | `docker build -t inboxverdict . && docker run -p 127.0.0.1:8501:8501 inboxverdict` |

### Triage your own mail

1. Copy `.env.example` to `.env` and add the keys you have. A source without a key is skipped, and the report says so.

   | Key | Used for | Where to get it |
   |---|---|---|
   | `ANTHROPIC_API_KEY` | AI verdict (paid per use) | [platform.claude.com](https://platform.claude.com) |
   | `VIRUSTOTAL_API_KEY` | URLs, domains, file hashes | [virustotal.com](https://www.virustotal.com/gui/my-apikey) |
   | `ABUSEIPDB_API_KEY` | Sending and link IPs | [abuseipdb.com](https://www.abuseipdb.com/account/api) |
   | `URLHAUS_AUTH_KEY` | Known malware URLs, hosts and payloads | [auth.abuse.ch](https://auth.abuse.ch) |

2. In `config.yaml`, set `organisation` to your domains, mail gateway and executives. Without this, impersonation checks and authentication results are unreliable.

### Check a whole inbox

Open **Triage**, choose **Check my inbox** and sign in with your address and an [app password](https://myaccount.google.com/apppasswords). It triages up to 500 of the newest emails over IMAP and lists the ones that need attention.

- The mailbox is opened read-only: nothing is deleted, moved or marked as read.
- Rules only by default, so nothing about your mail leaves your machine. Using your API keys is a separate tick box.
- It is set up for Gmail. Other IMAP providers need the `mailbox` section of `config.yaml`. Outlook.com and Microsoft 365 are not supported, because they require OAuth.

## What it checks

- **Headers:** sender, Reply-To, Return-Path, the Received chain, and SPF, DKIM and DMARC. Only results stamped by your own gateway are trusted, because a sender can forge the rest.
- **Links:** every URL, including targets hidden behind different link text, in forms, or behind `user@host`, backslash and decimal-IP tricks.
- **Attachments:** name, type and SHA256. ZIP indexes are read for file names. Nothing is extracted, opened or executed.
- **Heuristics:** 16 explainable rules, each with its points and its evidence.
- **Threat intelligence:** VirusTotal, AbuseIPDB and URLhaus, queried concurrently with caching and rate limits. Lookup only: nothing is uploaded.
- **AI verdict:** an independent second opinion from structured findings. The email body is never sent.
- **Reports:** HTML, PDF, Markdown and JSON, with every indicator defanged.

## How it works

```mermaid
flowchart LR
    A[".eml file"] --> B["Parser<br/>headers, links, attachments"]
    B --> C["Heuristics<br/>16 rules"]
    B --> D["Threat intel<br/>VirusTotal, AbuseIPDB, URLhaus"]
    C --> E["Rule score<br/>0 to 100"]
    D --> E
    C --> F["AI verdict<br/>structured findings only"]
    D --> F
    E --> G{"Decision"}
    F --> G
    G --> H["HTML, PDF, Markdown, JSON"]
    G --> I["Dashboard and history"]
```

**The AI cannot overrule strong evidence.** The sender controls some of the text the model reads, such as the subject line, so a crafted email could try to talk it into "Clean". The AI can raise a verdict, but it can never downgrade a rule-based Malicious. Disagreements are flagged for review.

More detail: [architecture](docs/architecture.md) and [design decisions](docs/design-decisions.md).

## Example output

| Triage report | Dashboard |
|---|---|
| ![A malicious verdict with its score and evidence](docs/screenshots/triage-report.png) | ![Dashboard with verdicts, findings, techniques and history](docs/screenshots/dashboard.png) |

The [sample PDF report](docs/sample-report.pdf), shown here as a page:

<p align="center"><img src="docs/screenshots/incident-report.png" alt="One-page incident report" width="640"></p>

<details>
<summary>JSON for SIEM and SOAR (shortened)</summary>

```json
{
  "report_id": "IV-20261203-33D7B26E",
  "verdict": "Malicious",
  "severity": "High",
  "category": "Credential phishing",
  "rule": { "score": 100, "verdict": "Malicious", "heuristic_points": 135, "intel_points": 40 },
  "iocs": [
    {
      "type": "url",
      "value": "hxxps://signin[.]qui11haven[.]test/verify?ref=48213",
      "context": "Link in body",
      "reputation": "malicious",
      "recommend_block": true
    }
  ]
}
```

Indicators are defanged here too. `inboxverdict.parser.indicators.refang` restores them for a blocklist.

</details>

## Measured results

From `python scripts/measure.py` on the five samples, with rules only and no AI:

| Measure | Result |
|---|---:|
| Phishing emails flagged | 3 of 3 |
| Phishing emails rated Malicious | 2 of 3 |
| Clean emails flagged | 0 of 2 |
| Median offline triage time | 3.1 ms |

The CEO fraud sample scores 65 and is rated Suspicious. It passes SPF, DKIM and DMARC and has no link or attachment, which is the kind of case the AI verdict is there for.

Five emails written by the author of the rules show that the pipeline works. They say nothing about accuracy on real mail. [Full results and method](docs/results.md)

## MITRE ATT&CK coverage

Mapped against Enterprise ATT&CK v20.1.

| Technique | Name | Tactic | Detected from |
|---|---|---|---|
| T1566.001 | Spearphishing Attachment | Initial Access | Risky file types, executables in archives |
| T1566.002 | Spearphishing Link | Initial Access | Mismatched, raw-IP, shortened, punycode or lookalike links |
| T1204.001 | Malicious Link | Execution | Same link rules, except lookalike domains |
| T1204.002 | Malicious File | Execution | Same attachment rules |
| T1036.007 | Double File Extension | Stealth | `label.pdf.js` and similar |
| T1684.001 | Impersonation | Stealth | Display-name spoofing, Reply-To mismatch, lookalike domains |
| T1684.002 | Email Spoofing | Stealth | SPF, DKIM or DMARC failure |
| T1583.001 | Domains | Resource Development | Lookalike domains |
| T1657 | Financial Theft | Impact | Payment and secrecy requests |

## Limitations

- Keyword rules are English only.
- The lookalike rule can flag a legitimate domain, such as a brand's country site that is not listed in `config.yaml`.
- Only the first 500,000 characters of an HTML body are fully parsed. After that, links are still extracted but their display text is not compared.
- Password-protected archives, QR codes and text inside images are not analysed.
- It recommends blocks but performs none.

## What I learned

- **Passing authentication is not proof of trust.** SPF, DKIM and DMARC prove which domain sent a message, not who is behind it. The CEO fraud sample passes all three.
- **Where a header came from matters as much as what it says.** Anyone can add an `Authentication-Results` line, and only the Received lines your own servers wrote are reliable.
- **An AI verdict needs limits.** The model reads attacker-written text, so its influence on the final decision has to be bounded in code.
- **Frameworks change.** ATT&CK has moved impersonation and email spoofing under T1684, so I checked each ID against the current version.

## Roadmap

- [ ] Evaluate on a large public phishing corpus and publish precision and recall
- [ ] Decode QR codes in images and PDFs
- [ ] Unwrap emails forwarded as attachments
- [ ] Read from a reporting mailbox through Microsoft Graph
- [ ] Export STIX 2.1 indicators and Sigma rules

## Development

```bash
pip install -r requirements-dev.txt && pre-commit install
pytest --cov
```

CI runs ruff, black, mypy in strict mode, the tests on Python 3.11 to 3.13, and a Docker build. See [CONTRIBUTING.md](CONTRIBUTING.md).

**Built with** Python, Pydantic, httpx, Jinja2, Streamlit and the Anthropic API. I used [Claude Code](https://claude.com/claude-code) as an AI pair programmer.

## Disclaimer

InboxVerdict supports an analyst and does not replace one. Verdicts can be wrong. Every sample brand, person and domain is fictional, and the samples' reputation data is simulated. Only triage email you are authorised to handle, and read [SECURITY.md](SECURITY.md) for what leaves your machine.

[MIT license](LICENSE). The bundled Inter font is under the [SIL Open Font License](static/Inter-OFL.txt).
