from __future__ import annotations

from contract_risk_scanner.models import Clause, TrafficLight
from contract_risk_scanner.risk_rules import RuleBasedRiskScanner


def test_rule_scanner_finds_red_and_yellow_risks() -> None:
    clause = Clause(
        id="clause_test",
        title="Limitation of Liability and Payment",
        page_start=1,
        page_end=1,
        text=(
            "Supplier shall have unlimited liability for any and all claims arising out of this Agreement. "
            "Customer may withhold payment and deduct from amounts due at any time. "
            "Invoices are payable Net 90."
        ),
    )

    risks, green_flags = RuleBasedRiskScanner().scan([clause])

    assert not green_flags
    assert any(risk.traffic_light == TrafficLight.red for risk in risks)
    assert any(risk.traffic_light == TrafficLight.yellow for risk in risks)
    assert any("unlimited" in risk.exact_language.lower() for risk in risks)


def test_rule_scanner_finds_green_flags() -> None:
    clause = Clause(
        id="clause_green",
        title="Standard Protections",
        page_start=2,
        page_end=2,
        text=(
            "Each party shall keep confidential information confidential. Payment is due within 30 days. "
            "Liability shall not exceed the fees paid in the twelve months before the claim."
        ),
    )

    risks, green_flags = RuleBasedRiskScanner().scan([clause])

    assert risks == []
    assert len(green_flags) >= 2
