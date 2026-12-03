# LinkedIn post draft

> Attach the 90-second demo video or the carousel. LinkedIn may reduce reach for posts with links in the text, so consider putting it in the first comment.

---

A CEO fraud email can pass SPF, DKIM and DMARC, with no link and no attachment. How should a triage tool handle it?

That question shaped InboxVerdict, a phishing triage tool I built to practise the work of a SOC analyst.

You give it a suspicious .eml file. It gives you a one-page incident report:

→ Where the links really go, and what the attachments hash to
→ 16 explainable checks, each with its evidence
→ Reputation from VirusTotal, AbuseIPDB and URLhaus
→ MITRE ATT&CK mapping and recommended actions
→ An optional AI second opinion

On my five fictional test emails, the rules flagged 3 of 3 phishing emails and 0 of 2 clean ones. That is far too small a set to claim accuracy, so testing on a public phishing corpus is next.

The CEO fraud email was the interesting one. The rules called it Suspicious, not Malicious. I left it that way, because tuning the rules until my own samples looked perfect would prove nothing.

My biggest lesson was about the AI. It reads text the attacker wrote, such as the subject line. So the code lets it raise a verdict, but never clear one the rules call Malicious.

Built with Python, Streamlit and the Anthropic API, with Claude Code as my AI pair programmer.

Code and a sample report: https://github.com/vighs08/AI-Phishing-Triage-Bot

If you work in a SOC, which check would you add first?

#CyberSecurity #SOCAnalyst #BlueTeam #Phishing #MITREATTACK #Python
