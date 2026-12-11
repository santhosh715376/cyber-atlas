"""Unit tests for deterministic RiskWeightedPathAnalyzer."""

import pytest

from app.graph.graph_models import AnalyzedAttackPath
from app.graph.risk_weighted_paths import RiskWeightedPathAnalyzer
from app.models.reasoning import EvidenceReference, ReasoningAssumption
from tests.conftest import make_phase3_analysis


def test_scores_and_prioritizes_paths_deterministically() -> None:
    analysis = make_phase3_analysis()
    high_path = AnalyzedAttackPath(
        path_id="AP-KEV",
        attack_path_node_id="ATTACK_PATH:AP-KEV",
        title="KEV path",
        starting_asset="127.0.0.1",
        relevant_cves=["CVE-2024-38476"],
        supporting_evidence=[
            EvidenceReference(source_type="nvd_cve", host_ip="127.0.0.1", detail="CPE match")
        ],
        confidence="high",
        continuity_valid=True,
    )
    weak_path = AnalyzedAttackPath(
        path_id="AP-LOW",
        attack_path_node_id="ATTACK_PATH:AP-LOW",
        title="Weak hypothesis",
        starting_asset="127.0.0.1",
        relevant_misconfigurations=["MISC-006"],
        assumptions=[
            ReasoningAssumption(
                assumption_id="A1",
                statement="Unverified auth",
                impact_if_false="Not exploitable",
                validation_step="Check AUTH",
            )
        ],
        missing_evidence=["Redis ACL status unknown"],
        confidence="low",
        continuity_valid=True,
    )

    prioritized = RiskWeightedPathAnalyzer().prioritize([weak_path, high_path], analysis)
    assert prioritized[0].path_id == "AP-KEV"
    assert prioritized[0].risk_category in {"Critical", "High"}
    assert prioritized[0].kev_count == 1
    assert prioritized[0].phase3_reference_max_score == pytest.approx(90.15)
    assert prioritized[1].path_id == "AP-LOW"
    assert prioritized[0].path_risk_score > prioritized[1].path_risk_score
    assert "not exploitation probability" in prioritized[0].prioritization_explanation.lower()
