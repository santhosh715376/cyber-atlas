"""Shared pytest fixtures for Phase 2, Phase 3, and Phase 4 tests."""

from pathlib import Path
from typing import Any, TypeVar

import pytest
from pydantic import BaseModel

from app.models.reasoning import (
    AttackPathCandidate,
    AttackPathCandidateList,
    AttackPathNode,
    AttackPathRelationship,
    EvidenceReference,
    ReasoningAssumption,
    ReconHostSummary,
    ReconnaissanceSummary,
    RelationshipStatus,
    RiskAssessment,
    RiskAssessmentList,
    SecurityReport,
    VulnerabilitySummary,
)
from app.models.scan import NormalizedHost, PortServiceInfo, ScanResult, ScanSummary
from app.vulnerability.models import (
    AnalysisSummary,
    AssessmentStatus,
    CVSSMetrics,
    EPSSMetrics,
    KEVInformation,
    MisconfigurationFinding,
    RiskAssessment as Phase3RiskAssessment,
    SeverityLevel,
    UnresolvedServiceRecord,
    VulnerabilityAnalysisResult,
    VulnerabilityFinding,
)

FIXTURES_DIR = Path(__file__).resolve().parent / "fixtures"
TSchema = TypeVar("TSchema", bound=BaseModel)


class MockStructuredLLM:
    """Deterministic mocked LLM client implementing StructuredLLMProtocol."""

    def __init__(
        self,
        responses_by_schema: dict[type[BaseModel], Any] | None = None,
        raise_on_check: Exception | None = None,
    ) -> None:
        self.base_url = "http://localhost:11434"
        self.model = "qwen2.5:7b"
        self.responses_by_schema = responses_by_schema or {}
        self.raise_on_check = raise_on_check
        self.calls: list[str] = []

    async def ensure_available(self) -> None:
        if self.raise_on_check is not None:
            raise self.raise_on_check

    async def generate_structured(
        self,
        system_prompt: str,
        user_prompt: str,
        schema: type[TSchema],
    ) -> TSchema:
        await self.ensure_available()
        self.calls.append(schema.__name__)
        item = self.responses_by_schema.get(schema)
        if isinstance(item, Exception):
            raise item
        if isinstance(item, schema):
            return item
        if isinstance(item, dict):
            return schema.model_validate(item)
        raise RuntimeError(f"No mock response configured for {schema.__name__}")


def make_phase2_scan(scan_id: str = "11111111-2222-3333-4444-555555555555") -> ScanResult:
    """Create a realistic Phase 2 ScanResult fixture."""
    return ScanResult(
        scan_id=scan_id,
        target="127.0.0.1",
        started_at="2026-12-10T12:00:00+00:00",
        completed_at="2026-12-10T12:00:05+00:00",
        hosts=[
            NormalizedHost(
                ip_address="127.0.0.1",
                status="up",
                open_ports=[
                    PortServiceInfo(
                        port=80,
                        protocol="tcp",
                        state="open",
                        service="http",
                        product="Apache httpd",
                        version="2.4.58",
                        reason="syn-ack",
                    ),
                    PortServiceInfo(
                        port=6379,
                        protocol="tcp",
                        state="open",
                        service="redis",
                        product="Redis key-value store",
                        version=None,
                        reason="syn-ack",
                    ),
                ],
                ports=[],
            )
        ],
        summary=ScanSummary(total_hosts=1, hosts_up=1, total_open_ports=2, total_ports=2),
    )


def make_phase3_analysis(scan_id: str = "11111111-2222-3333-4444-555555555555") -> VulnerabilityAnalysisResult:
    """Create a realistic Phase 3 VulnerabilityAnalysisResult fixture."""
    return VulnerabilityAnalysisResult(
        analysis_id="aaaaaaaa-1111-2222-3333-444444444444",
        scan_id=scan_id,
        target="127.0.0.1",
        analysis_status="completed",
        analyzed_at="2026-12-10T12:01:00+00:00",
        unresolved_services=[
            UnresolvedServiceRecord(
                host_ip="127.0.0.1",
                port=6379,
                protocol="tcp",
                service="redis",
                product="Redis key-value store",
                version=None,
                reason="Missing product version in Nmap fingerprint; cannot build reliable CPE.",
            )
        ],
        vulnerabilities=[
            VulnerabilityFinding(
                finding_id="vf-1",
                host_ip="127.0.0.1",
                port=80,
                protocol="tcp",
                service="http",
                product="Apache httpd",
                version="2.4.58",
                cpe="cpe:2.3:a:apache:http_server:2.4.58:*:*:*:*:*:*:*",
                cve_id="CVE-2024-38476",
                assessment_status=AssessmentStatus.POTENTIALLY_AFFECTED,
                cvss=CVSSMetrics(version="3.1", score=9.1, severity="CRITICAL"),
                epss=EPSSMetrics(score=0.75, percentile=0.98, score_date="2026-12-10"),
                known_exploited=True,
                kev_details=KEVInformation(cve_id="CVE-2024-38476", date_added="2024-07-08"),
                cwe_ids=["CWE-20"],
                description="Example Apache vulnerability",
                evidence=["Nmap discovered open tcp/80 on 127.0.0.1"],
                risk=Phase3RiskAssessment(
                    priority=SeverityLevel.CRITICAL,
                    score=90.15,
                    confidence="medium",
                    reasons=["CISA KEV + Critical CVSS"],
                ),
            )
        ],
        misconfigurations=[
            MisconfigurationFinding(
                finding_id="mf-1",
                rule_id="MISC-006",
                rule_name="Redis Service Exposure",
                description="Redis key-value store port is reachable.",
                severity=SeverityLevel.HIGH,
                host_ip="127.0.0.1",
                port=6379,
                protocol="tcp",
                service="redis",
                evidence=["Open tcp/6379 observed on 127.0.0.1"],
                potential_impact="Exposed Redis instance may allow unauthorized access if AUTH is disabled.",
                remediation="Require ACL auth and bind to isolated interface.",
                confidence="medium",
                validation_requirements=["Verify Redis AUTH is enabled"],
                risk=Phase3RiskAssessment(
                    priority=SeverityLevel.HIGH,
                    score=60.0,
                    confidence="medium",
                    reasons=["Rule MISC-006 exposure observation"],
                ),
            )
        ],
        summary=AnalysisSummary(
            total_hosts_analyzed=1,
            total_open_services=2,
            mapped_services=1,
            unresolved_services=1,
            total_vulnerabilities=1,
            known_exploited_count=1,
            total_misconfigurations=1,
            severity_breakdown={"Critical": 1, "High": 1, "Medium": 0, "Low": 0, "Informational": 0},
        ),
    )


def make_default_mock_llm_responses() -> dict[type[BaseModel], Any]:
    """Build valid grounded mock responses for all 5 Phase 4 agents."""
    evidence_http = EvidenceReference(
        source_type="nvd_cve",
        host_ip="127.0.0.1",
        port=80,
        cve_id="CVE-2024-38476",
        detail="Apache httpd 2.4.58 CPE applicability match on tcp/80",
    )
    evidence_redis = EvidenceReference(
        source_type="misconfiguration_rule",
        host_ip="127.0.0.1",
        port=6379,
        rule_id="MISC-006",
        detail="Redis exposure observation on tcp/6379",
    )
    assumption = ReasoningAssumption(
        assumption_id="A-1",
        statement="Apache httpd configuration enables vulnerable module path.",
        impact_if_false="CVE-2024-38476 would not be exploitable.",
        validation_step="Inspect Apache module configuration on host.",
    )
    recon = ReconnaissanceSummary(
        total_hosts=1,
        hosts_up=1,
        discovered_hosts=[
            ReconHostSummary(
                ip_address="127.0.0.1",
                status="up",
                open_ports=["80/tcp (Apache httpd 2.4.58)", "6379/tcp (Redis)"],
            )
        ],
        exposed_services_summary="Host 127.0.0.1 exposes HTTP (80/tcp) and Redis (6379/tcp).",
        key_observations=["Apache httpd 2.4.58 detected on 80/tcp"],
        data_gaps=["Redis version is missing in Nmap output"],
        evidence_references=[evidence_http, evidence_redis],
    )
    vuln = VulnerabilitySummary(
        total_vulnerabilities=1,
        known_exploited_count=1,
        total_misconfigurations=1,
        unresolved_products_count=1,
        highlighted_cves=["CVE-2024-38476"],
        highlighted_misconfigurations=["MISC-006"],
        summary_narrative="CVE-2024-38476 (KEV) potentially affects Apache httpd 2.4.58; Redis 6379 is exposed.",
        weakness_observations=["Redis mapping unresolved due to missing version"],
        evidence_references=[evidence_http, evidence_redis],
    )
    paths = AttackPathCandidateList(
        attack_paths=[
            AttackPathCandidate(
                path_id="AP-1",
                title="Web Exposure to Potential Local Service Pivot Hypothesis",
                starting_asset="127.0.0.1",
                intermediate_assets=[],
                target_asset="127.0.0.1",
                relevant_services=["80/tcp", "6379/tcp"],
                relevant_cves=["CVE-2024-38476"],
                relevant_misconfigurations=["MISC-006"],
                nodes=[
                    AttackPathNode(
                        node_id="n1",
                        node_type="host",
                        label="127.0.0.1",
                        host_ip="127.0.0.1",
                    ),
                    AttackPathNode(
                        node_id="n2",
                        node_type="vulnerability",
                        label="CVE-2024-38476",
                        host_ip="127.0.0.1",
                        port=80,
                        cve_id="CVE-2024-38476",
                    ),
                ],
                relationships=[
                    AttackPathRelationship(
                        source_node="n1",
                        target_node="n2",
                        relationship_type="EXPOSES_POTENTIAL_VULNERABILITY",
                        relationship_status=RelationshipStatus.EVIDENCE_SUPPORTED,
                        evidence_references=[evidence_http],
                        confidence="medium",
                        explanation="Port 80/tcp runs Apache httpd 2.4.58 matching CVE-2024-38476 CPE.",
                    )
                ],
                supporting_evidence=[evidence_http, evidence_redis],
                required_assumptions=[assumption],
                missing_evidence=["Local Apache configuration and Redis AUTH status unknown"],
                reachability_status="unknown",
                confidence="medium",
                validation_requirements=["Verify Apache patch level and Redis authentication"],
                potential_impact="Potential web server compromise if CVE-2024-38476 applies.",
                is_hypothesis=True,
            )
        ],
        reasoning_limitations=["Single-host scan; lateral reachability unknown."],
    )
    risks = RiskAssessmentList(
        assessments=[
            RiskAssessment(
                target_id="AP-1",
                target_type="attack_path",
                risk_score=88.0,
                risk_category="Critical",
                priority="Critical",
                phase3_reference_score=90.15,
                evidence_quality="medium",
                relationship_confidence="medium",
                explanation="Involves KEV-listed CVE-2024-38476 and exposed Redis service.",
                recommended_remediation=["Patch Apache httpd", "Require Redis AUTH"],
            )
        ]
    )
    report = SecurityReport(
        executive_summary="1 host analyzed; 1 KEV-listed potential CVE and 1 exposure observation identified.",
        reconnaissance_summary=recon.exposed_services_summary,
        vulnerability_summary=vuln.summary_narrative,
        misconfiguration_summary="Redis exposed on 6379/tcp (MISC-006); authentication status requires validation.",
        attack_path_findings=["AP-1: Hypothetical exposure path via Apache 80/tcp (CVE-2024-38476)."],
        risk_prioritization_summary="AP-1 prioritized Critical (88.0) preserving Phase 3 reference 90.15.",
        evidence=[evidence_http, evidence_redis],
        assumptions=[assumption],
        recommended_remediation=["Patch Apache httpd >= 2.4.60", "Enforce Redis ACL/AUTH"],
        assessment_limitations=["No active exploitation or authentication testing performed."],
    )
    return {
        ReconnaissanceSummary: recon,
        VulnerabilitySummary: vuln,
        AttackPathCandidateList: paths,
        RiskAssessmentList: risks,
        SecurityReport: report,
    }


@pytest.fixture
def sample_nmap_xml() -> str:
    """Return single-host Nmap XML fixture content."""
    return (FIXTURES_DIR / "sample_nmap.xml").read_text(encoding="utf-8")


@pytest.fixture
def multiple_hosts_xml() -> str:
    """Return multi-host IPv4/IPv6 Nmap XML fixture content."""
    return (FIXTURES_DIR / "multiple_hosts.xml").read_text(encoding="utf-8")


@pytest.fixture
def empty_scan_xml() -> str:
    """Return empty-hosts Nmap XML fixture content."""
    return (FIXTURES_DIR / "empty_scan.xml").read_text(encoding="utf-8")


@pytest.fixture
def invalid_scan_xml() -> str:
    """Return malformed Nmap XML fixture content."""
    return (FIXTURES_DIR / "invalid_scan.xml").read_text(encoding="utf-8")
