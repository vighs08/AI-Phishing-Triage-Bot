# 90-second demo script

## Before recording

- Set the display to 1920 x 1080 and the browser to full screen at 100% zoom.
- Run `streamlit run app.py`, then use **Clear history** on the Dashboard so the counters start at zero.
- With `ANTHROPIC_API_KEY` set, the AI score appears and each triage takes longer. Rehearse once to see the real timing.
- Close other tabs and turn off notifications. Never show `.env` or a real email.

## Shots

| Time | On screen | Say |
|---|---|---|
| 0:00-0:08 | Landing page | "Every reported phishing email needs the same checks. This is InboxVerdict, a tool I built to do them." |
| 0:08-0:18 | **Triage an email**, **Try a sample**, choose **Fake bank login**, then **Triage sample** | "I'll give it a fictional bank phish. It reads the headers, links and attachments, then checks reputation." |
| 0:18-0:32 | Verdict and score meter, then **Why this verdict**. Point at the lookalike domain | "Malicious, and here is why. The domain swaps two Ls for two ones, and the link shows the bank but opens somewhere else." |
| 0:32-0:42 | Indicators tab | "Every indicator is defanged, with its reputation and whether to block it. The reputation here is simulated, because the domains are fake." |
| 0:42-0:52 | ATT&CK and response tab | "The findings map to MITRE ATT&CK, with the next steps for the analyst." |
| 0:52-1:02 | **Download PDF**, then open it | "One click gives a one-page incident report for the ticket." |
| 1:02-1:18 | **Check another email**, then triage the **CEO fraud** sample | "This one is harder. It passes SPF, DKIM and DMARC, with no link or attachment. The rules still catch the impersonation and flag it for review." |
| 1:18-1:24 | Triage the **Genuine IT notice** sample | "And a real IT notice that mentions passwords and deadlines stays clean." |
| 1:24-1:30 | **Dashboard**, then the GitHub page | "The code and a sample report are on GitHub. Link below." |

If you record with the AI turned on, add this line at 0:32: "The AI gives a second opinion, but it can never clear something the rules call malicious."

## Making the README GIF

Record 0:08 to 0:42 without sound, export it at about 1000 px wide and under 10 MB, and save it as `docs/demo.gif`. Then replace the image at the top of `README.md`.
