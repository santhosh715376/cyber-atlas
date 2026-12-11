"""Unit tests for AttackGraphBuilder."""

from app.graph.graph_builder import AttackGraphBuilder
from app.graph.graph_models import (
    GraphNodeType,
    GraphRelationshipType,
    make_host_node_id,
    make_service_node_id,
    make_vulnerability_node_id,
)
from app.models.reasoning import (
    AttackPathCandidate,
    SecurityReasoningResult,
)
from app.models.scan import NormalizedHost, PortServiceInfo, ScanResult, ScanSummary
from app.vulnerability.models import (
    AnalysisSummary,
    CVSSMetrics,
    VulnerabilityAnalysisResult,
    VulnerabilityFinding,
)
from tests.conftest import make_default_mock_llm_responses, make_phase2_scan, make_phase3_analysis


def _make_reasoning(scan_id: str = "11111111-2222-3333-4444-555555555555") -> SecurityReasoningResult:
    defaults = make_default_mock_llm_responses()
    return SecurityReasoningResult(
        reasoning_id="rrrr1111-2222-3333-4444-555555555555",
        scan_id=scan_id,
        target="127.0.0.1",
        execution_status="completed",
        executed_at="2026-12-10T12:02:00+00:00",
        attack_path_candidates=defaults[next(k for k in defaults if k.__name__ == "AttackPathCandidateList")].attack_paths,
    )


def test_builds_multidigraph_with_deterministic_ids_and_no_duplicates() -> None:
    scan = make_phase2_scan()
    analysis = make_phase3_analysis(scan.scan_id)
    # Add duplicate CVE entry to verify deduplication
    analysis.vulnerabilities.append(analysis.vulnerabilities[0].model_copy(update={"finding_id": "vf-dup"}))
    reasoning = _make_reasoning(scan.scan_id)

    graph, validation, stats = AttackGraphBuilder().build(scan, analysis, reasoning)

    assert validation.is_valid is True
    assert stats.hosts == 1
    assert stats.services == 2
    assert stats.vulnerabilities == 1
    assert stats.misconfigurations == 1
    assert stats.attack_paths == 1
    assert make_host_node_id("127.0.0.1") in graph.nodes
    assert make_service_node_id("127.0.0.1", 80, "tcp") in graph.nodes
    assert make_vulnerability_node_id("CVE-2024-38476") in graph.nodes


def test_handles_multiple_hosts_without_inventing_connectivity_and_missing_reasoning() -> None:
    scan_id = "22222222-2222-3333-4444-555555555555"
    scan = ScanResult(
        scan_id=scan_id,
        target="192.168.56.0/29",
        started_at="2026-12-10T12:00:00+00:00",
        completed_at="2026-12-10T12:00:05+00:00",
        hosts=[
            NormalizedHost(
                ip_address="192.168.56.10",
                status="up",
                open_ports=[PortServiceInfo(port=22, protocol="tcp", state="open", service="ssh")],
            ),
            NormalizedHost(
                ip_address="192.168.56.20",
                status="up",
                open_ports=[PortServiceInfo(port=80, protocol="tcp", state="open", service="http")],
            ),
        ],
        summary=ScanSummary(total_hosts=2, hosts_up=2, total_open_ports=2, total_ports=2),
    )
    analysis = VulnerabilityAnalysisResult(
        analysis_id="bbbb1111-2222-3333-4444-555555555555",
        scan_id=scan_id,
        target="192.168.56.0/29",
        analyzed_at="2026-12-10T12:01:00+00:00",
        vulnerabilities=[],
        misconfigurations=[],
        summary=AnalysisSummary(total_hosts_analyzed=2, total_open_services=2),
    )

    graph, validation, stats = AttackGraphBuilder().build(scan, analysis, reasoning_result=None)

    assert validation.is_valid is True
    assert stats.hosts == 2
    assert stats.vulnerabilities == 0
    assert stats.attack_paths == 0
    assert any("Phase 4 reasoning data unavailable" in w for w in validation.warnings)
    # Hosts must remain disconnected (no fabricated lateral movement edges)
    h1 = make_host_node_id("192.168.56.10")
    h2 = make_host_node_id("192.168.56.20")
    assert not graph.has_edge(h1, h2)
    assert not graph.has_edge(h2, h1)


def test_rejects_fabricated_attack_path_starting_ip() -> None:
    scan = make_phase2_scan()
    analysis = make_phase3_analysis(scan.scan_id)
    reasoning = SecurityReasoningResult(
        reasoning_id="rrrr2222-2222-3333-4444-555555555555",
        scan_id=scan.scan_id,
        target="127.0.0.1",
        execution_status="completed",
        executed_at="2026-12-10T12:02:00+00:00",
        attack_path_candidates=[
            AttackPathCandidate(
                path_id="AP-BAD",
                title="Fabricated IP path",
                starting_asset="10.250.250.250",
                confidence="low",
                potential_impact="Should be rejected",
            )
        ],
    )
    graph, validation, stats = AttackGraphBuilder().build(scan, analysis, reasoning)
    assert stats.attack_paths == 0
    assert any("10.250.250.250" in w for w in validation.warnings)
