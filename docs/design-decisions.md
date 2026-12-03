# Design decisions

### Rules first, AI second

A rule can be explained, tested and tuned, and it works offline. The AI adds judgement where rules are weak, such as business email compromise. The rule score is left out of the prompt so the two opinions stay independent.

### The AI's influence is bounded in code

The sender writes the subject, display name and file names that the model reads. A prompt can ask the model to ignore instructions in that text but cannot guarantee it. So `decision.py` never lets the AI downgrade a rule-based Malicious. The cost is that a false Malicious from the rules always needs a human to clear it.

### Findings go to the AI, not the email

Sending structured findings limits the personal data shared, the room for prompt injection and the cost. The trade-off is that the model cannot notice something in the body that no rule extracted.

### Claude Haiku 5.5 by default

Triage is high-volume work on a small, structured input, which suits a low-cost model. `config.yaml` switches to Claude Opus 5.5 for harder cases at about 40 times the price. Each report shows its real token count and cost.

The response is constrained to a JSON schema, then validated. Technique IDs are checked against a fixed list, so an invented one is dropped. If the model refuses, the rules decide. There is no automatic retry on another model, which keeps cost and behaviour predictable.

### Lookup only

Uploading a file to a public sandbox can expose confidential content and tell an attacker they were noticed. InboxVerdict looks up hashes and URL identifiers and never submits anything.

### PDF through the installed browser

Printing the HTML report with headless Chrome or Edge means one template and identical output. WeasyPrint needs native libraries that are awkward to install on Windows, and ReportLab would need a second layout. The cost is a dependency on an installed browser, and the tool still writes the other formats without one.

### Standard library for email parsing

Python's `email` package handles MIME well. Less third-party code touches hostile input.

### SQLite for cache and history

It needs no server and is part of Python. It suits one analyst on one machine. A team deployment would need a shared database, logins and an audit trail.

### Streamlit for the dashboard

It keeps the project in one language. A small stylesheet (`ui/style.css`) gives it its own look and adapts it to phones and tablets, which Streamlit alone does only partly. Streamlit's iframe allows scripts, so the report preview sits in a second, fully sandboxed frame.

### Simulated intelligence for the samples

The samples use reserved domains that no provider can know about. Instead of pointing at real malicious sites, the demo reads a local file, and every output says the data is simulated.
