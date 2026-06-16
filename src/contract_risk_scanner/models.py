from __future__ import annotations

from datetime import UTC, datetime
from enum import StrEnum
from typing import Annotated

from pydantic import BaseModel, Field, computed_field


class TrafficLight(StrEnum):
    """Traffic-light legal risk status."""

    green = "green"
    yellow = "yellow"
    red = "red"


class RiskCategory(StrEnum):
    """B2B contract risk categories scanned by the agent."""

    payment_terms = "payment_terms"
    liability = "liability"
    indemnity = "indemnity"
    auto_renewal = "auto_renewal"
    termination = "termination"
    non_compete = "non_compete"
    ip_ownership = "ip_ownership"
    confidentiality = "confidentiality"
    data_security = "data_security"
    audit = "audit"
    governing_law = "governing_law"
    dispute_resolution = "dispute_resolution"
    assignment = "assignment"
    warranty = "warranty"
    other = "other"


class Severity(StrEnum):
    """Normalized risk severity."""

    low = "low"
    medium = "medium"
    high = "high"
    critical = "critical"


class ExtractedPage(BaseModel):
    """Text extracted from one contract page."""

    page_number: Annotated[int, Field(ge=1)]
    text: str


class Clause(BaseModel):
    """A contract clause candidate with location metadata."""

    id: str
    title: str
    text: str
    page_start: Annotated[int, Field(ge=1)]
    page_end: Annotated[int, Field(ge=1)]


class ClauseRisk(BaseModel):
    """Risk finding for a single clause."""

    clause_id: str
    title: str
    category: RiskCategory
    severity: Severity
    traffic_light: TrafficLight
    page_start: Annotated[int, Field(ge=1)]
    page_end: Annotated[int, Field(ge=1)]
    exact_language: str = Field(description="The contract language creating the issue.")
    issue: str = Field(description="Plain-English explanation of the legal/business risk.")
    business_impact: str
    recommended_redline: str
    confidence: Annotated[float, Field(ge=0.0, le=1.0)]
    source: str = Field(default="rules", description="rules or llm")


class GreenFlag(BaseModel):
    """Clause or pattern that protects the company."""

    title: str
    category: RiskCategory
    page_start: Annotated[int, Field(ge=1)]
    reason: str


class ContractMetadata(BaseModel):
    """Metadata about an ingested contract."""

    contract_id: str
    file_name: str
    uploaded_at: datetime = Field(default_factory=lambda: datetime.now(UTC))
    source: str = Field(default="api_upload")
    page_count: Annotated[int, Field(ge=0)] = 0


class ContractRiskReport(BaseModel):
    """Final 1-page traffic-light digest plus detailed redline findings."""

    metadata: ContractMetadata
    executive_summary: str
    overall_status: TrafficLight
    green_flags: list[GreenFlag] = Field(default_factory=list)
    risks: list[ClauseRisk] = Field(default_factory=list)
    recommended_next_action: str
    generated_at: datetime = Field(default_factory=lambda: datetime.now(UTC))

    @computed_field  # type: ignore[prop-decorator]
    @property
    def red_count(self) -> int:
        """Number of do-not-sign findings."""
        return sum(1 for risk in self.risks if risk.traffic_light == TrafficLight.red)

    @computed_field  # type: ignore[prop-decorator]
    @property
    def yellow_count(self) -> int:
        """Number of proceed-with-caution findings."""
        return sum(1 for risk in self.risks if risk.traffic_light == TrafficLight.yellow)

    @computed_field  # type: ignore[prop-decorator]
    @property
    def green_count(self) -> int:
        """Number of positive protective findings."""
        return len(self.green_flags)


class UploadResponse(BaseModel):
    """API response after a contract has been scanned."""

    contract_id: str
    overall_status: TrafficLight
    red_count: int
    yellow_count: int
    green_count: int
    report_json_url: str
    report_html_url: str
    report_markdown_url: str


class SlackChallenge(BaseModel):
    """Slack URL verification payload."""

    token: str | None = None
    challenge: str
    type: str
