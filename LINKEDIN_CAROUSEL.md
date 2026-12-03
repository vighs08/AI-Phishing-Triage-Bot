# LinkedIn carousel: 8 slides

**Format:** 1080 x 1350 px PDF. Background `#0B1220`, text `#E6EDF7`, secondary text `#9AABC4`, accent `#38BDF8`, font Inter. Use red, amber and green only for severity. Put the logo and slide number in the footer.

| # | Headline | Body | Visual |
|---|---|---|---|
| 1 | This email passed SPF, DKIM and DMARC. It is still fraud. | How I built a tool to triage it | The CEO fraud sender line, large: `Elena Marsh <elena.marsh.office[@]postbox-mail[.]test>` |
| 2 | Every reported email needs the same checks | Read the headers. Find the real link. Hash the attachment. Check reputation. Decide. Write it up. | Six steps as a vertical list |
| 3 | One file in, one report out | Parser → rules and threat intel → AI second opinion → verdict | The README architecture diagram, redrawn in the palette |
| 4 | The evidence comes with the verdict | Every point in the score has a reason you can check | `docs/screenshots/triage-report.png`, cropped to the verdict and findings |
| 5 | What I measured | 3 of 3 phishing emails flagged. 0 of 2 clean emails flagged. 3.1 ms median offline triage. **Five fictional emails, rules only: a working test, not an accuracy claim.** | Three large numbers, with the caveat at readable size |
| 6 | Mapped to MITRE ATT&CK v20.1 | 9 techniques across Initial Access, Execution, Stealth, Resource Development and Impact | `docs/screenshots/attack-mapping.png`, cropped to the table |
| 7 | What I learned | Authentication proves the domain, not the person. Anyone can forge a header. An AI that reads attacker text needs limits in code. | Three short statements |
| 8 | Try it in three commands | Open source, with no API keys needed for the demo. Which check would you add first? | Logo, `github.com/vighs08/AI-Phishing-Triage-Bot`, your name and "Open to SOC analyst roles" |

Run `python scripts/measure.py` before publishing and update slide 5 if the numbers have changed.
