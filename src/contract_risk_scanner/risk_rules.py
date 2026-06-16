from __future__ import annotations

import re
from collections.abc import Iterable
from dataclasses import dataclass

from contract_risk_scanner.models import (
    Clause,
    ClauseRisk,
    GreenFlag,
    RiskCategory,
    Severity,
    TrafficLight,
)


@dataclass(frozen=True)
class RiskRule:
    """Deterministic contract risk rule with redline guidance."""

    name: str
    category: RiskCategory
    severity: Severity
    traffic_light: TrafficLight
    patterns: tuple[re.Pattern[str], ...]
    issue: str
    business_impact: str
    recommended_redline: str
    confidence: float


@dataclass(frozen=True)
class GreenRule:
    """Deterministic positive-signal rule."""

    name: str
    category: RiskCategory
    patterns: tuple[re.Pattern[str], ...]
    reason: str


def _rx(pattern: str) -> re.Pattern[str]:
    return re.compile(pattern, re.IGNORECASE | re.DOTALL)


RISK_RULES: tuple[RiskRule, ...] = (
    RiskRule(
        name="Uncapped liability",
        category=RiskCategory.liability,
        severity=Severity.critical,
        traffic_light=TrafficLight.red,
        patterns=(
            _rx(r"unlimited\s+liabilit(?:y|ies)"),
            _rx(r"liability\s+.*?shall\s+not\s+be\s+limited"),
            _rx(r"no\s+limitation\s+of\s+liability"),
        ),
        issue="The agreement exposes the company to uncapped financial liability.",
        business_impact="A single breach, outage, data issue, or indemnity claim could exceed contract value and become balance-sheet material.",
        recommended_redline="Cap aggregate liability at fees paid or payable in the prior 12 months, with narrow carve-outs only for willful misconduct, confidentiality breach, and IP infringement.",
        confidence=0.93,
    ),
    RiskRule(
        name="Excessive liability cap multiplier",
        category=RiskCategory.liability,
        severity=Severity.high,
        traffic_light=TrafficLight.red,
        patterns=(
            _rx(r"(?:liability|damages).*?(?:three|four|five|six|seven|eight|nine|ten|[3-9]|10)\s*(?:x|times)"),
            _rx(r"(?:liability|damages).*?(?:300|400|500|600|700|800|900|1000)%"),
        ),
        issue="The liability cap appears materially higher than standard B2B risk allocation.",
        business_impact="The downside can exceed expected gross margin and make the deal economically irrational.",
        recommended_redline="Reduce the cap to 100% of fees paid/payable in the prior 12 months; if customer insists, use 2x only for specifically listed data/security breaches.",
        confidence=0.82,
    ),
    RiskRule(
        name="Broad indemnity",
        category=RiskCategory.indemnity,
        severity=Severity.high,
        traffic_light=TrafficLight.red,
        patterns=(
            _rx(r"indemnif(?:y|ies|ication).*?(?:any\s+and\s+all|all)\s+(?:claims|losses|damages|liabilities|expenses)"),
            _rx(r"defend,?\s+indemnify\s+and\s+hold\s+harmless.*?(?:arising\s+out\s+of|related\s+to)"),
        ),
        issue="Indemnity language is broad and may cover third-party and operational losses beyond your control.",
        business_impact="You could end up funding litigation or losses caused partly by the counterparty, end users, or ambiguous contract performance issues.",
        recommended_redline="Limit indemnity to third-party claims finally awarded by a court, caused by your breach, gross negligence, willful misconduct, or IP infringement; exclude indirect/consequential damages.",
        confidence=0.86,
    ),
    RiskRule(
        name="Long payment term",
        category=RiskCategory.payment_terms,
        severity=Severity.medium,
        traffic_light=TrafficLight.yellow,
        patterns=(
            _rx(r"net\s*(?:60|75|90|120)"),
            _rx(r"payment\s+.*?within\s+(?:60|75|90|120)\s+days"),
            _rx(r"invoice\s+.*?(?:60|75|90|120)\s+days"),
        ),
        issue="Payment terms delay cash collection beyond standard Net 30.",
        business_impact="Creates working-capital drag and shifts financing burden to your company.",
        recommended_redline="Change payment timing to Net 30 from invoice date, with undisputed amounts due on time even if a portion is disputed.",
        confidence=0.88,
    ),
    RiskRule(
        name="Unilateral setoff right",
        category=RiskCategory.payment_terms,
        severity=Severity.high,
        traffic_light=TrafficLight.red,
        patterns=(
            _rx(r"right\s+to\s+set\s*off"),
            _rx(r"may\s+withhold\s+payment\s+.*?(?:any|all)\s+amounts"),
            _rx(r"deduct\s+from\s+amounts\s+due"),
        ),
        issue="Counterparty can withhold or offset payments unilaterally.",
        business_impact="They can create leverage by delaying cash even when services/products were delivered.",
        recommended_redline="Permit withholding only for amounts disputed in good faith with written notice and require all undisputed amounts to be paid by the due date.",
        confidence=0.87,
    ),
    RiskRule(
        name="Automatic renewal with long notice window",
        category=RiskCategory.auto_renewal,
        severity=Severity.medium,
        traffic_light=TrafficLight.yellow,
        patterns=(
            _rx(r"automatically\s+renew.*?(?:unless|until).*?(?:60|90|120)\s+days"),
            _rx(r"auto[-\s]?renew.*?(?:60|90|120)\s+days"),
            _rx(r"renewal\s+term.*?unless.*?(?:60|90|120)\s+days"),
        ),
        issue="Auto-renewal requires a long advance cancellation notice.",
        business_impact="You can get trapped into another term because the cancellation window is easy to miss.",
        recommended_redline="Require affirmative written renewal or reduce non-renewal notice to 30 days with reminder notice at least 15 days before the deadline.",
        confidence=0.84,
    ),
    RiskRule(
        name="No convenience termination",
        category=RiskCategory.termination,
        severity=Severity.medium,
        traffic_light=TrafficLight.yellow,
        patterns=(
            _rx(r"may\s+not\s+terminate\s+(?:this\s+agreement|for\s+convenience)"),
            _rx(r"non[-\s]?cancellable"),
            _rx(r"termination\s+for\s+convenience\s+is\s+not\s+permitted"),
        ),
        issue="The contract restricts exit rights even if business needs change.",
        business_impact="You may owe fees for an underperforming vendor or unwanted commitment.",
        recommended_redline="Add termination for convenience on 30 days' written notice, with payment only for undisputed services delivered through termination date.",
        confidence=0.79,
    ),
    RiskRule(
        name="Broad non-compete or exclusivity",
        category=RiskCategory.non_compete,
        severity=Severity.critical,
        traffic_light=TrafficLight.red,
        patterns=(
            _rx(r"non[-\s]?compete"),
            _rx(r"shall\s+not\s+(?:directly\s+or\s+indirectly\s+)?compete"),
            _rx(r"exclusive\s+(?:provider|supplier|relationship|arrangement)"),
            _rx(r"shall\s+not\s+provide\s+.*?to\s+(?:competitors|third\s+parties)"),
        ),
        issue="The agreement may restrict your ability to serve other customers or compete in your market.",
        business_impact="This can block revenue, fundraising diligence, partnerships, and future strategic options.",
        recommended_redline="Delete non-compete/exclusivity language. If commercial exclusivity is unavoidable, limit it to named accounts, narrow territory, short term, and minimum revenue commitments.",
        confidence=0.91,
    ),
    RiskRule(
        name="Counterparty owns broad IP/work product",
        category=RiskCategory.ip_ownership,
        severity=Severity.high,
        traffic_light=TrafficLight.red,
        patterns=(
            _rx(r"(?:all|any)\s+(?:work\s+product|deliverables|inventions|developments).*?(?:shall\s+be|are)\s+(?:the\s+)?(?:exclusive\s+)?property\s+of\s+(?:customer|client|company)"),
            _rx(r"assigns?\s+.*?(?:all|any)\s+right,?\s+title\s+and\s+interest"),
            _rx(r"work\s+made\s+for\s+hire"),
        ),
        issue="IP assignment may transfer reusable platform code, tools, know-how, or generic deliverables.",
        business_impact="You could lose ownership of core assets needed to serve other customers.",
        recommended_redline="Customer owns only custom deliverables created specifically and exclusively for them; you retain background IP, tools, templates, models, know-how, and general improvements, with a limited license to customer as needed.",
        confidence=0.85,
    ),
    RiskRule(
        name="One-way confidentiality burden",
        category=RiskCategory.confidentiality,
        severity=Severity.medium,
        traffic_light=TrafficLight.yellow,
        patterns=(
            _rx(r"recipient\s+shall\s+not\s+disclose.*?discloser.*?(?:perpetual|indefinite)"),
            _rx(r"confidentiality\s+obligations\s+.*?(?:survive\s+indefinitely|in\s+perpetuity)"),
        ),
        issue="Confidentiality survival may be perpetual or one-sided.",
        business_impact="Operational compliance burden persists forever and may be disproportionate for ordinary business information.",
        recommended_redline="Use 3-5 year survival for ordinary confidential information; allow indefinite protection only for trade secrets while they remain trade secrets under law.",
        confidence=0.76,
    ),
    RiskRule(
        name="Overbroad audit rights",
        category=RiskCategory.audit,
        severity=Severity.medium,
        traffic_light=TrafficLight.yellow,
        patterns=(
            _rx(r"audit\s+.*?(?:at\s+any\s+time|without\s+notice|unrestricted|all\s+books\s+and\s+records)"),
            _rx(r"inspect\s+.*?(?:premises|systems|records).*?(?:at\s+any\s+time|without\s+notice)"),
        ),
        issue="Audit rights may be too broad or disruptive.",
        business_impact="Unbounded audits can expose sensitive systems, customer data, and engineering time.",
        recommended_redline="Limit audits to once annually, during business hours, on 10 business days' notice, scoped to compliance with this agreement, subject to security policies and confidentiality.",
        confidence=0.78,
    ),
    RiskRule(
        name="Unfavorable governing law/forum",
        category=RiskCategory.governing_law,
        severity=Severity.medium,
        traffic_light=TrafficLight.yellow,
        patterns=(
            _rx(r"governed\s+by\s+the\s+laws\s+of\s+.*?(?:without\s+regard|excluding)"),
            _rx(r"exclusive\s+jurisdiction\s+.*?(?:courts|tribunals)"),
            _rx(r"venue\s+.*?exclusively"),
        ),
        issue="Governing law or forum may create litigation cost/leverage issues.",
        business_impact="Disputes may need to be fought in an expensive or inconvenient jurisdiction.",
        recommended_redline="Use your home jurisdiction or a neutral commercially predictable venue; add pre-litigation executive escalation and optional mediation.",
        confidence=0.62,
    ),
    RiskRule(
        name="Warranty overreach",
        category=RiskCategory.warranty,
        severity=Severity.high,
        traffic_light=TrafficLight.red,
        patterns=(
            _rx(r"warrant(?:s|y).*?(?:uninterrupted|error[-\s]?free|defect[-\s]?free)"),
            _rx(r"warrant(?:s|y).*?meet\s+(?:all|any)\s+(?:requirements|expectations)"),
        ),
        issue="Warranty promises may guarantee perfect performance or subjective satisfaction.",
        business_impact="Creates breach exposure for normal bugs, outages, third-party dependencies, or changing requirements.",
        recommended_redline="Replace absolute warranties with commercially reasonable performance in material accordance with documentation, and make customer's exclusive remedy re-performance or refund of affected fees.",
        confidence=0.82,
    ),
    RiskRule(
        name="Assignment without consent",
        category=RiskCategory.assignment,
        severity=Severity.medium,
        traffic_light=TrafficLight.yellow,
        patterns=(
            _rx(r"may\s+assign\s+.*?without\s+(?:your|counterparty|other\s+party)\s+consent"),
            _rx(r"assign\s+this\s+agreement\s+.*?without\s+consent"),
        ),
        issue="Counterparty may assign the contract without your consent.",
        business_impact="You could be forced to work with a competitor, credit-risky entity, or operationally incompatible acquirer.",
        recommended_redline="Require prior written consent for assignment except to an affiliate or successor in connection with merger/acquisition, provided the assignee is not a competitor and assumes all obligations.",
        confidence=0.75,
    ),
)

GREEN_RULES: tuple[GreenRule, ...] = (
    GreenRule(
        name="Reasonable liability cap",
        category=RiskCategory.liability,
        patterns=(
            _rx(r"liability\s+.*?(?:shall\s+not\s+exceed|limited\s+to).*?(?:fees\s+paid|amounts\s+paid).*?(?:12|twelve)\s+months"),
        ),
        reason="Liability appears capped to a commercially standard fee-based amount.",
    ),
    GreenRule(
        name="Net 30 payment",
        category=RiskCategory.payment_terms,
        patterns=(_rx(r"net\s*30|within\s+30\s+days"),),
        reason="Payment timing is within standard Net 30 terms.",
    ),
    GreenRule(
        name="Mutual confidentiality",
        category=RiskCategory.confidentiality,
        patterns=(_rx(r"mutual\s+(?:non[-\s]?disclosure|confidentiality)|each\s+party\s+.*?confidential"),),
        reason="Confidentiality obligations appear reciprocal instead of one-way.",
    ),
    GreenRule(
        name="Convenience termination exists",
        category=RiskCategory.termination,
        patterns=(_rx(r"terminate\s+.*?for\s+convenience\s+.*?(?:30|thirty)\s+days"),),
        reason="The agreement includes a practical business exit right.",
    ),
)


class RuleBasedRiskScanner:
    """B2B contract risk scanner using explicit legal-business heuristics."""

    def scan(self, clauses: Iterable[Clause]) -> tuple[list[ClauseRisk], list[GreenFlag]]:
        """Return deterministic risk findings and protective green flags."""
        risks: list[ClauseRisk] = []
        green_flags: list[GreenFlag] = []
        seen_risk_keys: set[tuple[str, str]] = set()
        seen_green_keys: set[tuple[str, str]] = set()

        for clause in clauses:
            for rule in RISK_RULES:
                match = self._first_match(rule.patterns, clause.text)
                if not match:
                    continue
                key = (clause.id, rule.name)
                if key in seen_risk_keys:
                    continue
                risks.append(
                    ClauseRisk(
                        clause_id=clause.id,
                        title=rule.name,
                        category=rule.category,
                        severity=rule.severity,
                        traffic_light=rule.traffic_light,
                        page_start=clause.page_start,
                        page_end=clause.page_end,
                        exact_language=self._extract_window(clause.text, match.start(), match.end()),
                        issue=rule.issue,
                        business_impact=rule.business_impact,
                        recommended_redline=rule.recommended_redline,
                        confidence=rule.confidence,
                        source="rules",
                    )
                )
                seen_risk_keys.add(key)

            for green_rule in GREEN_RULES:
                match = self._first_match(green_rule.patterns, clause.text)
                if not match:
                    continue
                key = (clause.id, green_rule.name)
                if key in seen_green_keys:
                    continue
                green_flags.append(
                    GreenFlag(
                        title=green_rule.name,
                        category=green_rule.category,
                        page_start=clause.page_start,
                        reason=green_rule.reason,
                    )
                )
                seen_green_keys.add(key)

        return self._rank_risks(risks), green_flags[:8]

    @staticmethod
    def _first_match(patterns: Iterable[re.Pattern[str]], text: str) -> re.Match[str] | None:
        for pattern in patterns:
            match = pattern.search(text)
            if match:
                return match
        return None

    @staticmethod
    def _extract_window(text: str, start: int, end: int, radius: int = 360) -> str:
        left = max(0, start - radius)
        right = min(len(text), end + radius)
        snippet = text[left:right]
        return re.sub(r"\s+", " ", snippet).strip()

    @staticmethod
    def _rank_risks(risks: list[ClauseRisk]) -> list[ClauseRisk]:
        order = {
            Severity.critical: 0,
            Severity.high: 1,
            Severity.medium: 2,
            Severity.low: 3,
        }
        return sorted(risks, key=lambda risk: (order[risk.severity], risk.page_start, -risk.confidence))
