"""Regression tests for deterministic summaries, LLM validation, evidence grounding, and risk scoring."""

from pathlib import Path
from unittest.mock import MagicMock

import networkx as nx
import pytest

from app.agents.base_agent import (
    EvidenceContext,
    EvidenceGroundingValidator,
    InvalidLLMOutputError,
    OllamaStructuredClient,
)
from app.graph.attack_path_analyzer import AttackPathAnalyzer
from app.graph.graph_builder import AttackGraphBuilder
from app.graph.graph_models import AnalyzedAttackPath, GraphNodeType, GraphRelationshipType
from app.graph.graph_validator import GraphValidator
from app.graph.risk_weighted_paths import RiskWeightedPathAnalyzer
from app.models.reasoning import (
    AttackPathCandidate,
    AttackPathCandidateList,
    AttackPathNode,
    AttackPathRelationship,
    EvidenceReference,
    ReconnaissanceSummary,
    RelationshipStatus,
    RiskAssessment,
    RiskAssessmentList,
    SecurityReasoningResult,
    SecurityReport,
    VulnerabilitySummary,
)
from app.models.scan import NormalizedHost, PortServiceInfo, ScanResult, ScanSummary
from app.services.reasoning_service import ReasoningStorage, SecurityReasoningService
from app.services.scan_storage import ScanStorage
from app.vulnerability.analysis_service import AnalysisStorage
from app.vulnerability.models import (
    AnalysisSummary,
    AssessmentStatus,
    CPEMapping,
    CVSSMetrics,
    EPSSMetrics,
    MisconfigurationFinding,
    RiskAssessment as Phase3RiskAssessment,
    SeverityLevel,
    UnresolvedServiceRecord,
    VulnerabilityAnalysisResult,
    VulnerabilityFinding,
)
from app.workflows.security_workflow import SecurityWorkflow
from app.workflows.workflow_config import WorkflowConfig
from tests.conftest import MockStructuredLLM, make_phase2_scan, make_phase3_analysis


def _make_live_integration_datasets(
    scan_id: str = "35583163-b834-4622-bc4b-3496c2a81adf",
) -> tuple[ScanResult, VulnerabilityAnalysisResult]:
    """Build datasets matching the exact real-world E2E integration scan & analysis."""
    scan = ScanResult(
        scan_id=scan_id,
        target="127.0.0.1",
        scanner="Nmap",
        scan_status="completed",
        started_at="2026-12-10T15:57:02.492528+00:00",
        completed_at="2026-12-10T15:57:19.509033+00:00",
        hosts=[
            NormalizedHost(
                ip_address="127.0.0.1",
                status="up",
                reason="localhost-response",
                open_ports=[
                    PortServiceInfo(
                        port=135,
                        protocol="tcp",
                        state="open",
                        service="msrpc",
                        product="Microsoft Windows RPC",
                        reason="syn-ack",
                    ),
                    PortServiceInfo(
                        port=445,
                        protocol="tcp",
                        state="open",
                        service="microsoft-ds",
                        reason="syn-ack",
                    ),
                ],
                ports=[
                    PortServiceInfo(
                        port=135,
                        protocol="tcp",
                        state="open",
                        service="msrpc",
                        product="Microsoft Windows RPC",
                        reason="syn-ack",
                    ),
                    PortServiceInfo(
                        port=445,
                        protocol="tcp",
                        state="open",
                        service="microsoft-ds",
                        reason="syn-ack",
                    ),
                ],
            )
        ],
        summary=ScanSummary(total_hosts=1, hosts_up=1, total_open_ports=2, total_ports=2),
    )

    analysis = VulnerabilityAnalysisResult(
        analysis_id="a89cc67f-166b-4ef3-8e45-1c5cd3f38144",
        scan_id=scan_id,
        target="127.0.0.1",
        analysis_status="completed",
        analyzed_at="2026-12-10T15:57:49.783651+00:00",
        cpe_mappings=[
            CPEMapping(
                mapping_status="unresolved",
                reason="No verified product mapping available",
                original_service="msrpc",
                original_product="Microsoft Windows RPC",
            ),
            CPEMapping(
                mapping_status="unresolved",
                reason="No verified product mapping available",
                original_service="microsoft-ds",
            ),
        ],
        unresolved_services=[
            UnresolvedServiceRecord(
                host_ip="127.0.0.1",
                port=135,
                protocol="tcp",
                service="msrpc",
                product="Microsoft Windows RPC",
                reason="No verified product mapping available",
            ),
            UnresolvedServiceRecord(
                host_ip="127.0.0.1",
                port=445,
                protocol="tcp",
                service="microsoft-ds",
                reason="No verified product mapping available",
            ),
        ],
        vulnerabilities=[],
        misconfigurations=[
            MisconfigurationFinding(
                finding_id="7762d07b-88c9-4922-9b63-6bf99f9f285d",
                rule_id="MISC-005",
                rule_name="SMB Service Exposure",
                description="Server Message Block (SMB) file-sharing port is reachable.",
                severity=SeverityLevel.MEDIUM,
                host_ip="127.0.0.1",
                port=445,
                protocol="tcp",
                service="microsoft-ds",
                evidence=["Open tcp/445 observed on 127.0.0.1"],
                potential_impact="Exposed SMB may indicate share exposure.",
                remediation="Block SMB at untrusted boundaries and enforce SMB signing.",
                confidence="medium",
                validation_requirements=["Verify SMBv1 is disabled and SMB signing is required."],
                risk=Phase3RiskAssessment(
                    priority=SeverityLevel.MEDIUM,
                    score=40.0,
                    confidence="medium",
                    reasons=["Rule MISC-005 (SMB Service Exposure) is Medium."],
                ),
            )
        ],
        summary=AnalysisSummary(
            total_hosts_analyzed=1,
            total_open_services=2,
            mapped_services=0,
            unresolved_services=2,
            total_vulnerabilities=0,
            known_exploited_count=0,
            total_misconfigurations=1,
            severity_breakdown={"Critical": 0, "High": 0, "Medium": 1, "Low": 0, "Informational": 0},
        ),
    )
    return scan, analysis


def test_deterministic_summary_reconciliation_fixes_incorrect_llm_counts() -> None:
    scan, analysis = _make_live_integration_datasets()
    ctx = EvidenceContext.from_datasets(scan, analysis)
    validator = EvidenceGroundingValidator(ctx)

    bad_recon = ReconnaissanceSummary(
        total_hosts=0,
        hosts_up=0,
        total_open_ports=99,
        discovered_hosts=[],
        exposed_services_summary="Observed 127.0.0.1 exposing TCP/135 and TCP/445; also mentioned 10.10.10.50.",
        evidence_references=[EvidenceReference(source_type="nmap_scan", detail="Anchorless ref")],
    )
    fixed_recon, recon_warnings = validator.validate_recon_summary(bad_recon, scan_result=scan)

    assert fixed_recon.total_hosts == 1
    assert fixed_recon.hosts_up == 1
    assert fixed_recon.total_open_ports == 2
    assert len(fixed_recon.discovered_hosts) == 1
    assert fixed_recon.discovered_hosts[0].ip_address == "127.0.0.1"
    assert "Observed 127.0.0.1" in fixed_recon.exposed_services_summary
    assert fixed_recon.evidence_references == []
    assert any("total_hosts" in w for w in recon_warnings)
    assert any("hosts_up" in w for w in recon_warnings)
    assert any("10.10.10.50" in w for w in recon_warnings)
    assert any("anchorless" in w.lower() for w in recon_warnings)

    bad_vuln = VulnerabilitySummary(
        total_vulnerabilities=3,
        known_exploited_count=2,
        total_misconfigurations=0,
        unresolved_products_count=0,
        highlighted_cves=["CVE-2099-12345"],
        highlighted_misconfigurations=[],
        summary_narrative="No vulnerabilities found; SMB signing is not required on 127.0.0.1:445; CVE-2099-12345.",
        evidence_references=[],
    )
    fixed_vuln, vuln_warnings = validator.validate_vulnerability_summary(
        bad_vuln, analysis_result=analysis
    )

    assert fixed_vuln.total_vulnerabilities == 0
    assert fixed_vuln.known_exploited_count == 0
    assert fixed_vuln.total_misconfigurations == 1
    assert fixed_vuln.unresolved_products_count == 2
    assert fixed_vuln.highlighted_cves == []
    assert fixed_vuln.highlighted_misconfigurations == ["MISC-005"]
    assert any("total_vulnerabilities" in w for w in vuln_warnings)
    assert any("total_misconfigurations" in w for w in vuln_warnings)
    assert any("SMB signing" in w for w in vuln_warnings)
    assert any("zero findings" in w.lower() or "Contradictory" in w for w in vuln_warnings)


def test_attack_path_validator_deduplicates_downgrades_ungrounded_and_rejects_invalid_relationships() -> None:
    scan = make_phase2_scan()
    analysis = make_phase3_analysis(scan.scan_id)
    # Add a second discovered host without lateral reachability evidence
    scan.hosts.append(
        NormalizedHost(
            ip_address="192.168.56.20",
            status="up",
            open_ports=[PortServiceInfo(port=22, protocol="tcp", state="open", service="ssh")],
        )
    )
    ctx = EvidenceContext.from_datasets(scan, analysis)
    validator = EvidenceGroundingValidator(ctx)

    path_ungrounded = AttackPathCandidate(
        path_id="1",
        title="MSRPC SMB Exposure",
        starting_asset="127.0.0.1",
        target_asset="192.168.56.20",
        relevant_services=["80/tcp", "9999/tcp"],
        relevant_cves=["CVE-2024-38476", "CVE-2099-0002"],
        nodes=[
            AttackPathNode(node_id="h1", node_type="host", label="127.0.0.1", host_ip="127.0.0.1"),
            AttackPathNode(
                node_id="h2",
                node_type="host",
                label="192.168.56.20",
                host_ip="192.168.56.20",
            ),
        ],
        relationships=[
            AttackPathRelationship(
                source_node="h1",
                target_node="h2",
                relationship_type="LATERAL_COMPROMISE",
                relationship_status=RelationshipStatus.OBSERVED,
                evidence_references=[
                    EvidenceReference(source_type="nmap_scan", host_ip="127.0.0.1", port=80, detail="Open 80")
                ],
                confidence="high",
                explanation="Unproven pivot",
            )
        ],
        supporting_evidence=[],
        required_assumptions=[],
        reachability_status="observed",
        confidence="high",
        potential_impact="Host is confirmed vulnerable; successfully exploited across hosts.",
        is_hypothesis=False,
    )
    path_duplicate = path_ungrounded.model_copy(update={"path_id": "2"})

    validated, warnings = validator.validate_attack_paths([path_ungrounded, path_duplicate])

    assert len(validated) == 1
    kept = validated[0]
    assert kept.is_hypothesis is True
    assert kept.confidence == "low"
    assert kept.reachability_status == "unknown"
    assert kept.relevant_services == ["80/tcp"]
    assert kept.relevant_cves == ["CVE-2024-38476"]
    assert len(kept.required_assumptions) == 1
    assert kept.relationships[0].relationship_type == "RELATED_TO"
    assert kept.relationships[0].relationship_status == RelationshipStatus.HYPOTHETICAL
    assert kept.relationships[0].confidence == "low"
    assert any("duplicate" in w.lower() for w in warnings)
    assert any("invalid relationship_type" in w.lower() for w in warnings)
    assert any("cross-host" in w.lower() for w in warnings)
    assert any("Contradictory" in w for w in warnings)


def test_graph_validator_rejects_unknown_edges_and_downgrades_unverified_cross_host_edges() -> None:
    scan = make_phase2_scan()
    scan.hosts.append(
        NormalizedHost(
            ip_address="192.168.56.20",
            status="up",
            open_ports=[PortServiceInfo(port=22, protocol="tcp", state="open", service="ssh")],
        )
    )
    analysis = make_phase3_analysis(scan.scan_id)
    reasoning = SecurityReasoningResult(
        reasoning_id="r-cross",
        scan_id=scan.scan_id,
        target="127.0.0.1",
        execution_status="completed",
        executed_at="2026-12-10T12:00:00+00:00",
        attack_path_candidates=[],
    )

    graph = nx.MultiDiGraph(scan_id=scan.scan_id)
    graph.add_node(
        "HOST:127.0.0.1",
        node_id="HOST:127.0.0.1",
        node_type=GraphNodeType.HOST.value,
        label="127.0.0.1",
        scan_id=scan.scan_id,
        properties={"ip_address": "127.0.0.1"},
    )
    graph.add_node(
        "HOST:192.168.56.20",
        node_id="HOST:192.168.56.20",
        node_type=GraphNodeType.HOST.value,
        label="192.168.56.20",
        scan_id=scan.scan_id,
        properties={"ip_address": "192.168.56.20"},
    )
    graph.add_edge(
        "HOST:127.0.0.1",
        "HOST:192.168.56.20",
        key="REL:cross",
        relationship_id="REL:cross",
        relationship_type=GraphRelationshipType.NEXT_STEP.value,
        relationship_status=RelationshipStatus.OBSERVED.value,
        confidence="high",
        scan_id=scan.scan_id,
        evidence_references=[{"host_ip": "127.0.0.1", "detail": "Port 80 observed"}],
    )
    graph.add_edge(
        "HOST:127.0.0.1",
        "HOST:192.168.56.20",
        key="REL:bogus-type",
        relationship_id="REL:bogus-type",
        relationship_type="EXPLOITS_HOST",
        relationship_status=RelationshipStatus.OBSERVED.value,
        scan_id=scan.scan_id,
        evidence_references=[],
    )

    result = GraphValidator().validate(graph, scan, analysis, reasoning_result=reasoning)

    assert not graph.has_edge("HOST:127.0.0.1", "HOST:192.168.56.20", key="REL:bogus-type")
    cross_edge = graph.edges["HOST:127.0.0.1", "HOST:192.168.56.20", "REL:cross"]
    assert cross_edge["relationship_status"] == RelationshipStatus.HYPOTHETICAL.value
    assert cross_edge["confidence"] == "low"
    assert any("invalid relationship_type" in e for e in result.errors)
    assert any("Cross-host relationship" in w for w in result.warnings)


def test_risk_weighted_path_separates_confidence_and_caps_weak_hypotheses() -> None:
    analysis = make_phase3_analysis()

    weak_hypothetical_kev = AnalyzedAttackPath(
        path_id="AP-UNGROUNDED",
        attack_path_node_id="ATTACK_PATH:AP-UNGROUNDED",
        title="Ungrounded KEV Hypothesis",
        starting_asset="127.0.0.1",
        relevant_cves=["CVE-2024-38476"],
        supporting_evidence=[],
        resolved_relationship_ids=[],
        confidence="low",
        evidence_confidence="low",
        relationship_confidence="low",
        continuity_valid=False,
        is_hypothesis=True,
    )
    supported_path = AnalyzedAttackPath(
        path_id="AP-SUPPORTED",
        attack_path_node_id="ATTACK_PATH:AP-SUPPORTED",
        title="Evidence-Supported Path",
        starting_asset="127.0.0.1",
        relevant_cves=["CVE-2024-38476"],
        supporting_evidence=[
            EvidenceReference(source_type="nvd_cve", host_ip="127.0.0.1", port=80, detail="CPE match"),
            EvidenceReference(source_type="nmap_scan", host_ip="127.0.0.1", port=80, detail="Open tcp/80"),
        ],
        resolved_relationship_ids=["REL:1"],
        confidence="high",
        evidence_confidence="high",
        relationship_confidence="high",
        continuity_valid=True,
        is_hypothesis=True,
    )

    prioritized = RiskWeightedPathAnalyzer().prioritize(
        [weak_hypothetical_kev, supported_path], analysis
    )

    assert prioritized[0].path_id == "AP-SUPPORTED"
    assert prioritized[1].path_id == "AP-UNGROUNDED"
    assert prioritized[0].evidence_confidence == "high"
    assert prioritized[0].relationship_confidence == "high"
    assert prioritized[1].evidence_confidence == "low"
    assert prioritized[1].relationship_confidence == "low"
    assert prioritized[1].path_risk_score <= 42.0
    assert prioritized[0].path_risk_score > prioritized[1].path_risk_score
    assert "does not prove the asset is safe or non-exploitable" in prioritized[1].prioritization_explanation


@pytest.mark.anyio
async def test_ollama_malformed_json_raises_invalid_output_error() -> None:
    fake_model = MagicMock()
    fake_model.invoke.return_value = MagicMock(content="{not valid json")
    client = OllamaStructuredClient(
        base_url="http://localhost:11434",
        model="qwen2.5:1.5b",
        chat_model=fake_model,
    )

    with pytest.raises(InvalidLLMOutputError):
        await client.generate_structured("sys", "user", ReconnaissanceSummary)


@pytest.mark.anyio
async def test_full_workflow_reconciles_qwen15b_style_errors_on_live_dataset(tmp_path: Path) -> None:
    scan, analysis = _make_live_integration_datasets()
    scan_storage = ScanStorage(tmp_path / "scans")
    analysis_storage = AnalysisStorage(tmp_path / "analyses")
    reasoning_storage = ReasoningStorage(tmp_path / "reasoning")
    scan_storage.save_scan(scan)
    analysis_storage.save_analysis(analysis)

    # Emulate exact failure modes seen in first qwen2.5:1.5b E2E run
    faulty_llm = MockStructuredLLM(
        {
            ReconnaissanceSummary: ReconnaissanceSummary(
                total_hosts=0,
                hosts_up=0,
                discovered_hosts=[],
                exposed_services_summary="Detected services on 127.0.0.1.",
                evidence_references=[],
            ),
            VulnerabilitySummary: VulnerabilitySummary(
                total_vulnerabilities=0,
                known_exploited_count=0,
                total_misconfigurations=0,
                unresolved_products_count=0,
                highlighted_cves=[],
                highlighted_misconfigurations=[],
                summary_narrative="No vulnerabilities found; SMB signing is not required.",
                evidence_references=[],
            ),
            AttackPathCandidateList: AttackPathCandidateList(
                attack_paths=[
                    AttackPathCandidate(
                        path_id="1",
                        title="MSRPC Port 135 Exposure",
                        starting_asset="127.0.0.1",
                        relevant_services=["135/tcp"],
                        confidence="high",
                        potential_impact="Potential lateral movement if abused.",
                        is_hypothesis=True,
                    ),
                    AttackPathCandidate(
                        path_id="3",
                        title="MSRPC Port 135 Exposure",
                        starting_asset="127.0.0.1",
                        relevant_services=["135/tcp"],
                        confidence="high",
                        potential_impact="Duplicate hypothesis.",
                        is_hypothesis=True,
                    ),
                ]
            ),
            RiskAssessmentList: RiskAssessmentList(
                assessments=[
                    RiskAssessment(
                        target_id="127.0.0.1",
                        target_type="host",
                        risk_score=65.0,
                        risk_category="High",
                        priority="High",
                        phase3_reference_score=None,
                        evidence_quality="Untrusted",
                        relationship_confidence="high",
                        explanation="High confidence risk despite missing evidence.",
                    )
                ]
            ),
            SecurityReport: SecurityReport(
                executive_summary="Summary for 127.0.0.1.",
                reconnaissance_summary="1 host up.",
                vulnerability_summary="0 CVEs.",
                misconfiguration_summary="MISC-005 requires validation.",
                attack_path_findings=["Hypothesis 1"],
                risk_prioritization_summary="Prioritized MISC-005.",
            ),
        }
    )

    workflow = SecurityWorkflow(
        config=WorkflowConfig(ollama_base_url="http://localhost:11434", ollama_model="qwen2.5:1.5b"),
        scan_storage=scan_storage,
        analysis_storage=analysis_storage,
        llm_client=faulty_llm,
    )
    service = SecurityReasoningService(workflow=workflow, reasoning_storage=reasoning_storage)

    result = await service.execute_reasoning(scan.scan_id)

    assert result.reconnaissance_summary is not None
    assert result.reconnaissance_summary.total_hosts == 1
    assert result.reconnaissance_summary.hosts_up == 1
    assert result.reconnaissance_summary.total_open_ports == 2
    assert len(result.reconnaissance_summary.discovered_hosts) == 1

    assert result.vulnerability_summary is not None
    assert result.vulnerability_summary.total_misconfigurations == 1
    assert result.vulnerability_summary.unresolved_products_count == 2
    assert result.vulnerability_summary.highlighted_misconfigurations == ["MISC-005"]

    assert len(result.attack_path_candidates) == 1
    assert result.attack_path_candidates[0].confidence == "low"
    assert result.attack_path_candidates[0].is_hypothesis is True
    assert result.risk_assessments[0].relationship_confidence == "low"
    assert result.risk_assessments[0].phase3_reference_score == pytest.approx(40.0)

    # Verify Phase 5 graph stays idempotent & consistent across repeated builds
    builder = AttackGraphBuilder()
    g1, v1, s1 = builder.build(scan, analysis, result)
    g2, v2, s2 = builder.build(scan, analysis, result)
    assert s1.model_dump() == s2.model_dump()
    assert g1.nodes["ATTACK_PATH:1"]["confidence"] == "low"
    assert v1.is_valid is True
    assert v2.is_valid is True
