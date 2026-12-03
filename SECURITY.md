# Security

## Reporting a vulnerability

Please use **Security > Report a vulnerability** on GitHub, not a public issue. Include the steps to reproduce it, and use a synthetic email, never a real one.

Only the latest release is supported.

## What leaves your machine

| Destination | What is sent | When |
|---|---|---|
| VirusTotal | URLs (base64-encoded), domains, file hashes | Its key is set |
| AbuseIPDB | Public IP addresses | Its key is set |
| URLhaus | URLs, domains, IPs, file hashes | Its key is set |
| AI provider | Structured findings: headers, defanged links, file names, matched phrases, reputation | Its key is set |

- Files are never uploaded, and URLs are never submitted for scanning or visited.
- The email body is not sent to the AI provider, and recipient addresses are redacted from the findings.
- Your own domains (`organisation.internal_domains`) are never looked up.
- **A phishing URL can contain the victim's address or a tracking token.** Looking it up reveals that value to the provider. If this matters to you, leave those keys unset.

## Handling hostile input

- Attachments are hashed in memory. Only a ZIP's file index is read. Nothing is extracted.
- Text from the email is escaped in HTML, Markdown and terminal output. Control and bidirectional characters are removed.
- Reports contain no scripts. Their Content Security Policy blocks scripts and all network requests.
- The AI treats email text as evidence, not instructions, and cannot downgrade a rule-based Malicious verdict.

## Local data

`data/` holds triage history and cached lookups in unencrypted SQLite files. `out/` holds reports. Both are git-ignored. The dashboard has no login and listens on localhost only, so do not expose it to a network.

The Docker image runs Chromium without its own sandbox, because that sandbox cannot start in an unprivileged container. It only prints InboxVerdict's own script-free report.
