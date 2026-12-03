"""What every AI provider must accept and return."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Literal, Protocol

from pydantic import BaseModel, ConfigDict, Field


class TechniqueMapping(BaseModel):
    model_config = ConfigDict(extra="forbid")

    id: str = Field(description="ATT&CK technique ID from the allowed list")
    rationale: str = Field(description="One short sentence citing the evidence")


class Assessment(BaseModel):
    """The JSON the model must return."""

    model_config = ConfigDict(extra="forbid")

    verdict: Literal["Malicious", "Suspicious", "Clean"]
    confidence: int = Field(description="Confidence in the verdict, from 0 to 100")
    executive_summary: str = Field(
        description="At most three short sentences for a non-technical manager"
    )
    explanation: str = Field(
        description="Plain-English reasoning for an L1 analyst, under 110 words, citing evidence"
    )
    techniques: list[TechniqueMapping]
    recommended_actions: list[str] = Field(
        description="Three to five specific next steps, most urgent first, under 20 words each"
    )


@dataclass(frozen=True)
class Completion:
    assessment: Assessment
    model: str
    input_tokens: int
    output_tokens: int


class AIProvider(Protocol):
    name: str

    def assess(self, system: str, findings: str) -> Completion:
        """Return a validated assessment or raise AIProviderError."""
        ...
