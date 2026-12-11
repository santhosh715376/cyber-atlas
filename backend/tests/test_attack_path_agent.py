"""Unit tests for AttackPathAgent and EvidenceGroundingValidator."""

import pytest

from app.agents.attack_path_agent import AttackPathAgent
from app.agents.base_agent import EvidenceContext
from app.models.reasoning import (
    AttackPathCandidate,
    AttackPathCandidateList,
    AttackPathNode,
    AttackPathRelationship,
    EvidenceReference,
    ReconnaissanceSummary,
    RelationshipStatus,
    VulnerabilitySummary,
)
from tests.conftest import MockStructuredLLM, make_phase2_scan, make_phase3_analysis


@pytest.mark.anyio
async def test_attack_path_agent_rejects_fabricated_ips_unsupported_cves_and_ungrounded_edges() -> None:
    scan = make_phase2_scan()
    analysis = make_phase3_analysis()
    ctx = EvidenceContext.from_datasets(scan, analysis)

    fabricated_path = AttackPathCandidate(
        path_id="AP-FAKE",
        title="Fabricated Host Pivot",
        starting_asset="192.168.99.99",
        confidence="high",
        potential_impact="Should be rejected",
    )
    grounded_with_gaps = AttackPathCandidate(
        path_id="AP-1",
        title="Apache Exposure Path",
        starting_asset="127.0.0.1",
        intermediate_assets=["10.0.0.99"],  # fabricated intermediate IP
        relevant_cves=["CVE-2024-38476", "CVE-2099-0001"],  # 1 real, 1 unsupported
        nodes=[
            AttackPathNode(node_id="n1", node_type="host", label="127.0.0.1", host_ip="127.0.0.1"),
            AttackPathNode(
                node_id="n2",
                node_type="vulnerability",
                label="CVE-2024-38476",
                host_ip="127.0.0.1",
                cve_id="CVE-2024-38476",
            ),
        ],
        relationships=[
            AttackPathRelationship(
                source_node="n1",
                target_node="n2",
                relationship_type="LATERAL_MOVE",
                relationship_status=RelationshipStatus.OBSERVED,
                evidence_references=[],  # missing evidence -> must be downgraded to hypothetical
                confidence="high",
                explanation="Unproven jump",
            )
        ],
        reachability_status="observed",
        confidence="medium",
        potential_impact="Potential impact",
        is_hypothesis=False,
    )

    mock_llm = MockStructuredLLM(
        {
            AttackPathCandidateList: AttackPathCandidateList(
                attack_paths=[fabricated_path, grounded_with_gaps],
                reasoning_limitations=["No lateral reachability data."],
            )
        }
    )

    agent = AttackPathAgent(mock_llm)
    paths, limitations, warnings = await agent.analyze(
        recon_summary=ReconnaissanceSummary(exposed_services_summary="HTTP open"),
        vuln_summary=VulnerabilitySummary(summary_narrative="CVE-2024-38476"),
        scan_result=scan,
        analysis_result=analysis,
        evidence_context=ctx,
    )

    assert len(paths) == 1
    kept = paths[0]
    assert kept.path_id == "AP-1"
    assert kept.intermediate_assets == []
    assert kept.relevant_cves == ["CVE-2024-38476"]
    assert kept.is_hypothesis is True
    assert kept.relationships[0].relationship_status == RelationshipStatus.HYPOTHETICAL
    assert kept.relationships[0].confidence == "low"
    assert any("192.168.99.99" in w for w in warnings)
    assert any("CVE-2099-0001" in w for w in warnings)
    assert any("hypothetical" in w.lower() for w in warnings)
    assert limitations == ["No lateral reachability data."]
