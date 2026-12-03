# Architecture

One pipeline serves both the command line and the dashboard. `TriagePipeline.triage()` takes raw bytes and returns a `TriageReport`.

```mermaid
sequenceDiagram
    participant U as CLI or dashboard
    participant P as Pipeline
    participant H as Heuristics
    participant T as Threat intel
    participant A as AI provider
    U->>P: raw .eml bytes
    P->>P: parse (ParsedEmail, raw indicators)
    P->>H: run 16 rules
    H-->>P: findings with points and evidence
    P->>T: look up indicators concurrently
    T-->>P: reputations, or a reason for each gap
    P->>A: structured, defanged findings
    A-->>P: JSON verdict, or a failure status
    P->>P: score, decide, defang
    P-->>U: TriageReport
```

## Modules

| Path | Responsibility |
|---|---|
| `parser/` | Bytes to `ParsedEmail`. URL and domain helpers, defanging |
| `heuristics/` | The rules, lookalike detection, scoring and classification |
| `enrichment/` | One class per source, plus cache, rate limiter and orchestration |
| `ai/` | Prompt, providers, validation and cost |
| `decision.py` | Combines the rule and AI verdicts |
| `playbook.py` | Standard wording when there is no AI verdict |
| `pipeline.py` | Runs the stages and assembles the report |
| `report/` | HTML, Markdown, JSON and PDF |
| `mailbox.py` | Reads an IMAP inbox, read-only, and runs the pipeline on each message |
| `store.py` | Triage history and dashboard metrics |
| `theme.py` | Every colour and font used by the UI and reports |
| `cli.py`, `ui/`, `app.py` | Interfaces |

## Two models, one boundary

`ParsedEmail` holds live indicators and stays in memory. `TriageReport` is the only thing that is displayed, saved or exported, and it is fully defanged. A test scans every output format of every sample for live indicators.

## Scoring

Each rule adds its points once, however often it fires. Threat intel adds 40 points for a malicious result or 15 for a suspicious one, also once. The total is capped at 100.

| Score | Rule verdict |
|---|---|
| 70 to 100 | Malicious |
| 35 to 69 | Suspicious |
| 0 to 34 | Clean |

The final verdict then follows this table:

| Situation | Final verdict | Review advised |
|---|---|---|
| No AI verdict | Rule verdict | If Suspicious |
| Both agree | That verdict | If Suspicious |
| AI is more severe | AI verdict | Yes |
| Rules say Suspicious, AI says Clean at 80% confidence or more | Clean | Yes |
| Any other case where the AI is less severe | Rule verdict | Yes |

Thresholds, points and phrases are set in `config.yaml`.

## Failure behaviour

| Failure | Result |
|---|---|
| Missing key | Source skipped and named in the report |
| Timeout, bad key, quota or unexpected response | That lookup is marked as an error. Others continue |
| Rate limit needs a long wait | Lookup deferred, so triage stays fast |
| AI error, refusal or invalid JSON | Rule verdict used, with the reason shown |
| No browser for PDF | Other formats are still written |
| Not an email | Friendly error. A batch continues with the next file |
