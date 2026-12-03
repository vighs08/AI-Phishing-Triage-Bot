"""Data models shared by every stage.

``ParsedEmail`` holds raw indicators and stays in memory. ``TriageReport`` is what
leaves the tool, and every indicator in it is already defanged.
"""

from __future__ import annotations

from datetime import datetime
from enum import StrEnum

from pydantic import BaseModel, Field


class Verdict(StrEnum):
    CLEAN = "Clean"
    SUSPICIOUS = "Suspicious"
    MALICIOUS = "Malicious"

    @property
    def rank(self) -> int:
        return list(Verdict).index(self)


class Severity(StrEnum):
    INFO = "Informational"
    LOW = "Low"
    MEDIUM = "Medium"
    HIGH = "High"


class IOCType(StrEnum):
    URL = "url"
    DOMAIN = "domain"
    IP = "ip"
    SHA256 = "sha256"
    EMAIL = "email"


class Reputation(StrEnum):
    MALICIOUS = "malicious"
    SUSPICIOUS = "suspicious"
    CLEAN = "clean"
    UNKNOWN = "unknown"
    SKIPPED = "skipped"
    ERROR = "error"


class Category(StrEnum):
    CREDENTIAL_PHISHING = "Credential phishing"
    MALWARE_DELIVERY = "Malware delivery"
    BEC = "Business email compromise"
    UNCLASSIFIED = "Unclassified phishing"
    NONE = "No threat identified"


def format_duration(seconds: float | None) -> str:
    """11 ms, 4.2 s, or n/a."""
    if seconds is None:
        return "n/a"
    return f"{seconds * 1000:.0f} ms" if seconds < 1 else f"{seconds:.1f} s"


# --- Parsed email (raw, in memory only) ---------------------------------------


class Mailbox(BaseModel):
    display_name: str = ""
    address: str = ""

    @property
    def domain(self) -> str:
        return self.address.rpartition("@")[2].lower()


class ReceivedHop(BaseModel):
    from_host: str = ""
    by_host: str = ""
    ip: str = ""
    timestamp: datetime | None = None


class AuthResults(BaseModel):
    """SPF, DKIM and DMARC outcomes; ``missing`` when no trusted header exists."""

    spf: str = "missing"
    dkim: str = "missing"
    dmarc: str = "missing"
    authserv_id: str = ""


class ExtractedUrl(BaseModel):
    url: str
    host: str
    display_text: str = ""
    display_host: str = ""
    source: str = "text"


class Attachment(BaseModel):
    filename: str
    content_type: str
    size: int
    sha256: str
    archive_members: list[str] = []


class ParsedEmail(BaseModel):
    source_name: str
    sha256: str
    subject: str = ""
    sender: Mailbox = Mailbox()
    reply_to: Mailbox | None = None
    return_path: Mailbox | None = None
    recipients: list[str] = []
    message_id: str = ""
    date: datetime | None = None
    received: list[ReceivedHop] = []
    sender_ip: str = ""
    auth: AuthResults = AuthResults()
    text_body: str = ""
    html_text: str = ""
    urls: list[ExtractedUrl] = []
    attachments: list[Attachment] = []

    @property
    def searchable_text(self) -> str:
        return "\n".join((self.subject, self.text_body, self.html_text))


# --- Findings -----------------------------------------------------------------


class HeuristicHit(BaseModel):
    rule_id: str
    title: str
    severity: Severity
    points: int
    evidence: str
    techniques: list[str] = []
    # Raw indicators this rule points at. Never serialised.
    implicated: list[str] = Field(default=[], exclude=True)


class IntelResult(BaseModel):
    source: str
    indicator: str
    indicator_type: IOCType
    reputation: Reputation
    detail: str = ""
    cached: bool = False
    simulated: bool = False


class IOC(BaseModel):
    type: IOCType
    value: str
    context: str
    reputation: Reputation = Reputation.UNKNOWN
    intel: list[IntelResult] = []
    recommend_block: bool = False


class Technique(BaseModel):
    id: str
    name: str
    tactic: str
    rationale: str = ""


class RuleVerdict(BaseModel):
    score: int
    verdict: Verdict
    heuristic_points: int
    intel_points: int


class AIUsage(BaseModel):
    provider: str
    model: str
    input_tokens: int
    output_tokens: int
    cost_usd: float | None = None
    latency_seconds: float


class AIVerdict(BaseModel):
    verdict: Verdict
    confidence: int
    executive_summary: str
    explanation: str
    techniques: list[Technique] = []
    recommended_actions: list[str] = []
    usage: AIUsage


class TimelineEvent(BaseModel):
    timestamp: datetime
    event: str
    source: str


class EmailSummary(BaseModel):
    source_name: str
    sha256: str
    subject: str
    sender: str
    reply_to: str = ""
    return_path: str = ""
    message_id: str = ""
    date: datetime | None = None
    sender_ip: str = ""
    hops: int = 0


class TriageReport(BaseModel):
    """The complete, defanged result of one triage."""

    schema_version: str = "1.0"
    report_id: str
    generated_at: datetime
    analyst: str
    tlp: str
    tool_version: str
    verdict: Verdict
    severity: Severity
    category: Category
    needs_review: bool = False
    verdict_basis: str
    executive_summary: str
    explanation: str
    email: EmailSummary
    auth: AuthResults
    rule: RuleVerdict
    ai: AIVerdict | None = None
    ai_status: str
    heuristics: list[HeuristicHit]
    iocs: list[IOC]
    intel_sources: dict[str, str]
    simulated_intel: bool = False
    techniques: list[Technique]
    timeline: list[TimelineEvent]
    actions_taken: list[str]
    recommended_actions: list[str]
    lessons_learned: list[str]
    triage_seconds: float

    @property
    def blocked_candidates(self) -> list[IOC]:
        return [ioc for ioc in self.iocs if ioc.recommend_block]
