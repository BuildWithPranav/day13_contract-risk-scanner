from __future__ import annotations

import uuid
from dataclasses import dataclass

from contract_risk_scanner.clause_extractor import ClauseExtractor
from contract_risk_scanner.config import Settings
from contract_risk_scanner.llm import LlmRiskAnalyzer
from contract_risk_scanner.models import (
    ClauseRisk,
    ContractMetadata,
    ContractRiskReport,
    ExtractedPage,
    GreenFlag,
    Severity,
    TrafficLight,
)
from contract_risk_scanner.pdf import PdfTextExtractor
from contract_risk_scanner.risk_rules import RuleBasedRiskScanner


@dataclass
class ContractAnalyzer:
    """End-to-end contract analysis pipeline."""

    settings: Settings
    pdf_extractor: PdfTextExtractor
    clause_extractor: ClauseExtractor
    rules_scanner: RuleBasedRiskScanner
    llm_analyzer: LlmRiskAnalyzer

    @classmethod
    def from_settings(cls, settings: Settings) -> ContractAnalyzer:
        """Create analyzer with production defaults."""
        return cls(
            settings=settings,
            pdf_extractor=PdfTextExtractor(),
            clause_extractor=ClauseExtractor(),
            rules_scanner=RuleBasedRiskScanner(),
            llm_analyzer=LlmRiskAnalyzer(settings),
        )

    async def analyze_pdf(
        self,
        pdf_bytes: bytes,
        file_name: str,
        source: str = "api_upload",
        contract_id: str | None = None,
    ) -> ContractRiskReport:
        """Analyze a PDF contract and return the final traffic-light digest."""
        pages = await self.pdf_extractor.extract_pages(pdf_bytes)
        return await self.analyze_pages(
            pages=pages,
            file_name=file_name,
            source=source,
            contract_id=contract_id or str(uuid.uuid4()),
        )

    async def analyze_pages(
        self,
        pages: list[ExtractedPage],
        file_name: str,
        source: str,
        contract_id: str,
    ) -> ContractRiskReport:
        """Analyze already extracted pages."""
        clauses = self.clause_extractor.extract(pages)
        rule_risks, green_flags = self.rules_scanner.scan(clauses)
        llm_risks = await self.llm_analyzer.analyze_clauses(clauses)
        risks = self._merge_risks(rule_risks, llm_risks)
        overall_status = self._overall_status(risks)
        metadata = ContractMetadata(
            contract_id=contract_id,
            file_name=file_name,
            source=source,
            page_count=len(pages),
        )
        return ContractRiskReport(
            metadata=metadata,
            executive_summary=self._executive_summary(overall_status, risks, green_flags),
            overall_status=overall_status,
            green_flags=green_flags,
            risks=risks[:20],
            recommended_next_action=self._next_action(overall_status, risks),
        )

    @staticmethod
    def _merge_risks(rule_risks: list[ClauseRisk], llm_risks: list[ClauseRisk]) -> list[ClauseRisk]:
        severity_order = {
            Severity.critical: 0,
            Severity.high: 1,
            Severity.medium: 2,
            Severity.low: 3,
        }
        seen: set[tuple[str, str, str]] = set()
        merged: list[ClauseRisk] = []
        for risk in [*rule_risks, *llm_risks]:
            key = (risk.clause_id, risk.category.value, risk.exact_language[:100].lower())
            if key in seen:
                continue
            merged.append(risk)
            seen.add(key)
        return sorted(
            merged,
            key=lambda risk: (severity_order[risk.severity], risk.page_start, -risk.confidence),
        )

    @staticmethod
    def _overall_status(risks: list[ClauseRisk]) -> TrafficLight:
        if any(risk.traffic_light == TrafficLight.red for risk in risks):
            return TrafficLight.red
        if any(risk.traffic_light == TrafficLight.yellow for risk in risks):
            return TrafficLight.yellow
        return TrafficLight.green

    @staticmethod
    def _executive_summary(
        status: TrafficLight, risks: list[ClauseRisk], green_flags: list[GreenFlag]
    ) -> str:
        red_count = sum(1 for risk in risks if risk.traffic_light == TrafficLight.red)
        yellow_count = sum(1 for risk in risks if risk.traffic_light == TrafficLight.yellow)
        top_categories = []
        for risk in risks[:5]:
            label = risk.category.value.replace("_", " ")
            if label not in top_categories:
                top_categories.append(label)

        if status == TrafficLight.red:
            return (
                f"Do not sign as-is. The scan found {red_count} red issue(s) and "
                f"{yellow_count} caution item(s), concentrated around "
                f"{', '.join(top_categories) or 'material contract terms'}."
            )
        if status == TrafficLight.yellow:
            return (
                f"Proceed only after targeted negotiation. The scan found {yellow_count} caution "
                f"item(s) and {len(green_flags)} protective clause(s)."
            )
        return (
            f"No material red/yellow issues were detected by the configured scanner. "
            f"The scan identified {len(green_flags)} protective clause(s), but legal review is still recommended before signature."
        )

    @staticmethod
    def _next_action(status: TrafficLight, risks: list[ClauseRisk]) -> str:
        if status == TrafficLight.red:
            red_titles = [risk.title for risk in risks if risk.traffic_light == TrafficLight.red][:3]
            return "Send back a redline before signature. Prioritize: " + "; ".join(red_titles)
        if status == TrafficLight.yellow:
            return "Negotiate the yellow clauses or get business sign-off documenting accepted risk."
        return "Proceed to normal legal approval workflow; no automated blocker detected."
