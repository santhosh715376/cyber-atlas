"""Unit tests for RiskAgent."""

import pytest

from app.agents.risk_agent import RiskAgent
from app.models.reasoning import AttackPathCandidate, RiskAssessment, RiskAssessmentList
from tests.conftest import MockStructuredLLM, make_phase3_analysis


@pytest.mark.anyio
async def test_risk_agent_preserves_phase3_reference_score() -> None:
    analysis = make_phase3_analysis()
    path = AttackPathCandidate(
        path_id="AP-1",
        title="Apache Path",
        starting_asset="127.0.0.1",
        confidence="medium",
        potential_impact="Web impact",
    )

    mock_list = RiskAssessmentList(
        assessments=[
            RiskAssessment(
                target_id="CVE-2024-38476",
                target_type="vulnerability",
                risk_score=92.0,
                risk_category="Critical",
                priority="Critical",
                phase3_reference_score=None,  # should be filled from Phase 3
                evidence_quality="medium",
                relationship_confidence="medium",
                explanation="KEV + Critical CVSS",
                recommended_remediation=["Patch Apache"],
            )
        ]
    )

    agent = RiskAgent(MockStructuredLLM({RiskAssessmentList: mock_list}))
    assessments = await agent.analyze([path], analysis)

    assert len(assessments) == 1
    assert assessments[0].phase3_reference_score == pytest.approx(90.15)
