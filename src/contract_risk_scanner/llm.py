from __future__ import annotations

import json
from dataclasses import dataclass
from typing import Any

import structlog
from openai import AsyncOpenAI, OpenAIError
from pydantic import BaseModel, Field, ValidationError
from tenacity import retry, retry_if_exception_type, stop_after_attempt, wait_exponential_jitter

from contract_risk_scanner.config import Settings
from contract_risk_scanner.models import Clause, ClauseRisk, RiskCategory, Severity, TrafficLight

logger = structlog.get_logger(__name__)


class LlmRiskPayload(BaseModel):
    """Validated JSON payload expected from the LLM."""

    risks: list[ClauseRisk] = Field(default_factory=list)


@dataclass
class LlmRiskAnalyzer:
    """LLM enrichment layer that converts nuanced legal language into structured risks."""

    settings: Settings

    def __post_init__(self) -> None:
        self._client: AsyncOpenAI | None = None
        if self.settings.has_openai and self.settings.openai_api_key:
            self._client = AsyncOpenAI(
                api_key=self.settings.openai_api_key.get_secret_value(),
                timeout=self.settings.openai_timeout_seconds,
            )

    async def analyze_clauses(self, clauses: list[Clause], max_clauses: int = 24) -> list[ClauseRisk]:
        """Analyze highest-value clause candidates with an LLM, if configured."""
        if not self._client:
            return []

        prioritized = self._prioritize_clauses(clauses)[:max_clauses]
        if not prioritized:
            return []

        risks: list[ClauseRisk] = []
        batch_size = 6
        for offset in range(0, len(prioritized), batch_size):
            batch = prioritized[offset : offset + batch_size]
            try:
                payload = await self._call_openai(batch)
                risks.extend(payload.risks)
            except Exception as exc:  # Fail open: deterministic rules still produce a report.
                logger.warning("llm_batch_failed", error=str(exc), offset=offset)
        return self._dedupe(risks)

    @retry(
        retry=retry_if_exception_type((OpenAIError, TimeoutError, json.JSONDecodeError, ValidationError)),
        wait=wait_exponential_jitter(initial=1, max=12),
        stop=stop_after_attempt(3),
        reraise=True,
    )
    async def _call_openai(self, clauses: list[Clause]) -> LlmRiskPayload:
        if not self._client:
            return LlmRiskPayload()

        response = await self._client.chat.completions.create(
            model=self.settings.openai_model,
            temperature=0.1,
            response_format={"type": "json_object"},
            messages=[
                {
                    "role": "system",
                    "content": self._system_prompt(),
                },
                {
                    "role": "user",
                    "content": json.dumps(
                        {
                            "instruction": "Scan these B2B contract clauses and return JSON only.",
                            "allowed_categories": [category.value for category in RiskCategory],
                            "allowed_severities": [severity.value for severity in Severity],
                            "allowed_traffic_lights": [light.value for light in TrafficLight],
                            "clauses": [clause.model_dump() for clause in clauses],
                        },
                        ensure_ascii=False,
                    ),
                },
            ],
        )
        content = response.choices[0].message.content or "{}"
        raw: dict[str, Any] = json.loads(content)
        normalized = self._normalize_risk_payload(raw, clauses)
        return LlmRiskPayload.model_validate(normalized)

    @staticmethod
    def _system_prompt() -> str:
        return """
You are a B2B contract risk reviewer for a company deciding whether to sign an agreement.
Return strict JSON with shape: {"risks": [ClauseRisk, ...]}.
Each risk must include exactly these fields:
clause_id, title, category, severity, traffic_light, page_start, page_end, exact_language,
issue, business_impact, recommended_redline, confidence, source.

Focus only on material business/legal risks:
- payment terms, unilateral setoff, refund/credit exposure
- liability caps, exclusions, consequential damages, carve-outs
- indemnity scope and defense obligations
- auto-renewal, cancellation windows, termination rights
- non-compete, exclusivity, non-solicit overreach
- IP ownership, work-made-for-hire, feedback rights, model/data rights
- confidentiality survival and one-way obligations
- data security, audit rights, DPA/SOC2 obligations
- governing law, venue, arbitration, assignment, warranties

Use traffic_light rules:
- red: do not sign without changing the exact language
- yellow: acceptable only after business/legal review or negotiation
- green findings are NOT returned here; only risks

Rules:
- Quote the exact risky words in exact_language.
- recommended_redline must be a concrete replacement or negotiation instruction.
- Never invent clauses not present in the input.
- Use source="llm".
- Confidence must be 0.0 to 1.0.
""".strip()

    @staticmethod
    def _normalize_risk_payload(raw: dict[str, Any], clauses: list[Clause]) -> dict[str, Any]:
        clauses_by_id = {clause.id: clause for clause in clauses}
        normalized_risks: list[dict[str, Any]] = []
        for item in raw.get("risks", []):
            if not isinstance(item, dict):
                continue
            clause_id = str(item.get("clause_id", ""))
            clause = clauses_by_id.get(clause_id)
            if not clause:
                continue
            normalized = {
                "clause_id": clause_id,
                "title": str(item.get("title") or "LLM Identified Contract Risk")[:140],
                "category": item.get("category", RiskCategory.other.value),
                "severity": item.get("severity", Severity.medium.value),
                "traffic_light": item.get("traffic_light", TrafficLight.yellow.value),
                "page_start": clause.page_start,
                "page_end": clause.page_end,
                "exact_language": str(item.get("exact_language") or clause.text[:900]),
                "issue": str(item.get("issue") or "Potential business/legal risk detected."),
                "business_impact": str(item.get("business_impact") or "Requires review before signing."),
                "recommended_redline": str(
                    item.get("recommended_redline")
                    or "Narrow this clause to market-standard scope and require mutual obligations."
                ),
                "confidence": float(item.get("confidence") or 0.65),
                "source": "llm",
            }
            normalized_risks.append(normalized)
        return {"risks": normalized_risks}

    @staticmethod
    def _prioritize_clauses(clauses: list[Clause]) -> list[Clause]:
        keywords = (
            "liability",
            "indemn",
            "payment",
            "invoice",
            "renew",
            "termination",
            "non-compete",
            "exclusive",
            "intellectual property",
            "work product",
            "confidential",
            "audit",
            "governing law",
            "venue",
            "warrant",
            "assign",
            "data",
            "security",
        )

        def score(clause: Clause) -> int:
            text = f"{clause.title} {clause.text}".lower()
            return sum(3 for keyword in keywords if keyword in text) + min(len(text) // 1000, 3)

        return sorted(clauses, key=score, reverse=True)

    @staticmethod
    def _dedupe(risks: list[ClauseRisk]) -> list[ClauseRisk]:
        seen: set[tuple[str, RiskCategory, str]] = set()
        unique: list[ClauseRisk] = []
        for risk in risks:
            key = (risk.clause_id, risk.category, risk.exact_language[:80].lower())
            if key in seen:
                continue
            unique.append(risk)
            seen.add(key)
        return unique
