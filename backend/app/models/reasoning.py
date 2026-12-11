"""Pydantic models for Phase 4 multi-agent security reasoning and LangGraph outputs."""

from enum import Enum
from typing import Any

from pydantic import BaseModel, Field


class RelationshipStatus(str, Enum):
    """Epistemic status for proposed attack-path relationships."""

    OBSERVED = "observed"
    EVIDENCE_SUPPORTED = "evidence_supported"
    INFERRED = "inferred"
    HYPOTHETICAL = "hypothetical"
    REQUIRES_VALIDATION = "requires_validation"


class EvidenceReference(BaseModel):
    """Traceable reference pointing back to Phase 2 or Phase 3 evidence."""

    source_type: str = Field(..., min_length=1)
    host_ip: str | None = None
    port: int | None = Field(default=None, ge=1, le=65535)
    cve_id: str | None = None
    rule_id: str | None = None
    detail: str = Field(..., min_length=1)


class ReasoningAssumption(BaseModel):
    """Explicit assumption required for a security reasoning step or hypothesis."""

    assumption_id: str = Field(..., min_length=1)
    statement: str = Field(..., min_length=1)
    impact_if_false: str = Field(..., min_length=1)
    validation_step: str = Field(..., min_length=1)


class ReconHostSummary(BaseModel):
    """Structured host overview produced by the Reconnaissance Agent."""

    ip_address: str
    hostname: str | None = None
    status: str
    open_ports: list[str] = Field(default_factory=list)


class ReconnaissanceSummary(BaseModel):
    """Structured network reconnaissance summary generated from Phase 2 scan data."""

    total_hosts: int = Field(default=0, ge=0)
    hosts_up: int = Field(default=0, ge=0)
    total_open_ports: int = Field(default=0, ge=0)
    discovered_hosts: list[ReconHostSummary] = Field(default_factory=list)
    exposed_services_summary: str
    key_observations: list[str] = Field(default_factory=list)
    data_gaps: list[str] = Field(default_factory=list)
    evidence_references: list[EvidenceReference] = Field(default_factory=list)


class VulnerabilitySummary(BaseModel):
    """Structured vulnerability intelligence summary generated from Phase 3 data."""

    total_vulnerabilities: int = Field(default=0, ge=0)
    known_exploited_count: int = Field(default=0, ge=0)
    total_misconfigurations: int = Field(default=0, ge=0)
    unresolved_products_count: int = Field(default=0, ge=0)
    highlighted_cves: list[str] = Field(default_factory=list)
    highlighted_misconfigurations: list[str] = Field(default_factory=list)
    summary_narrative: str
    weakness_observations: list[str] = Field(default_factory=list)
    evidence_references: list[EvidenceReference] = Field(default_factory=list)


class AttackPathNode(BaseModel):
    """Node within a proposed attack-path hypothesis."""

    node_id: str = Field(..., min_length=1)
    node_type: str = Field(..., min_length=1)
    label: str = Field(..., min_length=1)
    host_ip: str | None = None
    port: int | None = Field(default=None, ge=1, le=65535)
    cve_id: str | None = None


class AttackPathRelationship(BaseModel):
    """Directed relationship connecting two attack-path nodes with provenance."""

    source_node: str = Field(..., min_length=1)
    target_node: str = Field(..., min_length=1)
    relationship_type: str = Field(..., min_length=1)
    relationship_status: RelationshipStatus
    evidence_references: list[EvidenceReference] = Field(default_factory=list)
    confidence: str = Field(..., pattern="^(high|medium|low)$")
    explanation: str = Field(..., min_length=1)


class AttackPathCandidate(BaseModel):
    """Evidence-supported potential attack-path hypothesis requiring validation."""

    path_id: str = Field(..., min_length=1)
    title: str = Field(..., min_length=1)
    starting_asset: str = Field(..., min_length=1)
    intermediate_assets: list[str] = Field(default_factory=list)
    target_asset: str | None = None
    relevant_services: list[str] = Field(default_factory=list)
    relevant_cves: list[str] = Field(default_factory=list)
    relevant_misconfigurations: list[str] = Field(default_factory=list)
    nodes: list[AttackPathNode] = Field(default_factory=list)
    relationships: list[AttackPathRelationship] = Field(default_factory=list)
    supporting_evidence: list[EvidenceReference] = Field(default_factory=list)
    required_assumptions: list[ReasoningAssumption] = Field(default_factory=list)
    missing_evidence: list[str] = Field(default_factory=list)
    reachability_status: str = "unknown"
    confidence: str = Field(..., pattern="^(high|medium|low)$")
    validation_requirements: list[str] = Field(default_factory=list)
    potential_impact: str = Field(..., min_length=1)
    is_hypothesis: bool = True


class AttackPathCandidateList(BaseModel):
    """Structured wrapper returned by the Attack-Path Reasoning Agent."""

    attack_paths: list[AttackPathCandidate] = Field(default_factory=list)
    reasoning_limitations: list[str] = Field(default_factory=list)


class RiskAssessment(BaseModel):
    """AI-assisted contextual risk assessment preserving Phase 3 reference scores."""

    target_id: str = Field(..., min_length=1)
    target_type: str = Field(..., min_length=1)
    risk_score: float = Field(..., ge=0.0, le=100.0)
    risk_category: str = Field(..., pattern="^(Critical|High|Medium|Low|Informational)$")
    priority: str = Field(..., min_length=1)
    phase3_reference_score: float | None = Field(default=None, ge=0.0, le=100.0)
    evidence_quality: str = Field(..., min_length=1)
    relationship_confidence: str = Field(..., pattern="^(high|medium|low)$")
    explanation: str = Field(..., min_length=1)
    recommended_remediation: list[str] = Field(default_factory=list)


class RiskAssessmentList(BaseModel):
    """Structured wrapper returned by the Risk Assessment Agent."""

    assessments: list[RiskAssessment] = Field(default_factory=list)


class SecurityReport(BaseModel):
    """Executive and technical cybersecurity assessment report."""

    verified_statistics: dict[str, Any] = Field(default_factory=dict)
    factual_summary: str = ""
    llm_narrative_warnings: list[str] = Field(default_factory=list)
    executive_summary: str
    reconnaissance_summary: str
    vulnerability_summary: str
    misconfiguration_summary: str
    attack_path_findings: list[str] = Field(default_factory=list)
    risk_prioritization_summary: str
    evidence: list[EvidenceReference] = Field(default_factory=list)
    assumptions: list[ReasoningAssumption] = Field(default_factory=list)
    recommended_remediation: list[str] = Field(default_factory=list)
    assessment_limitations: list[str] = Field(default_factory=list)


class SecurityReasoningResult(BaseModel):
    """Canonical persisted JSON output for a Phase 4 LangGraph reasoning execution."""

    reasoning_id: str
    scan_id: str
    target: str
    execution_status: str
    executed_at: str
    model_info: dict[str, Any] = Field(default_factory=dict)
    reconnaissance_summary: ReconnaissanceSummary | None = None
    vulnerability_summary: VulnerabilitySummary | None = None
    attack_path_candidates: list[AttackPathCandidate] = Field(default_factory=list)
    risk_assessments: list[RiskAssessment] = Field(default_factory=list)
    security_report: SecurityReport | None = None
    validation_warnings: list[str] = Field(default_factory=list)
    errors: list[str] = Field(default_factory=list)
    execution_metadata: dict[str, Any] = Field(default_factory=dict)
    source_scan_summary: dict[str, Any] = Field(default_factory=dict)
    source_analysis_summary: dict[str, Any] = Field(default_factory=dict)


class ReasoningListItem(BaseModel):
    """Summary entry for listing available Phase 4 reasoning results."""

    reasoning_id: str
    scan_id: str
    target: str
    execution_status: str
    executed_at: str
    model: str | None = None
    attack_path_count: int
    risk_assessment_count: int


class ReasoningListResponse(BaseModel):
    """Response model for listing available reasoning outputs."""

    total: int
    reasoning_results: list[ReasoningListItem]


class AttackPathsResponse(BaseModel):
    """Response model for retrieving proposed attack-path candidates."""

    scan_id: str
    execution_status: str
    total_attack_paths: int
    attack_path_candidates: list[AttackPathCandidate]
    validation_warnings: list[str] = Field(default_factory=list)


class ReportResponse(BaseModel):
    """Response model for retrieving the generated security assessment report."""

    scan_id: str
    execution_status: str
    executed_at: str
    security_report: SecurityReport


class JobStatus(str, Enum):
    """Lifecycle states for asynchronous Phase 4 reasoning jobs."""

    QUEUED = "queued"
    RUNNING = "running"
    COMPLETED = "completed"
    PARTIAL = "partial"
    FAILED = "failed"
    INTERRUPTED = "interrupted"


class ReasoningJobRecord(BaseModel):
    """Persisted metadata and stage progress for an asynchronous reasoning job."""

    job_id: str
    scan_id: str
    status: JobStatus
    current_stage: str | None = None
    stage_statuses: dict[str, str] = Field(default_factory=dict)
    created_at: str
    started_at: str | None = None
    completed_at: str | None = None
    reasoning_id: str | None = None
    error: str | None = None
    error_type: str | None = None
    validation_warnings: list[str] = Field(default_factory=list)
    model: str | None = None
    resumable: bool = False


class ReasoningJobSubmitResponse(BaseModel):
    """HTTP 202 response returned when an async reasoning job is queued."""

    job_id: str
    scan_id: str
    status: JobStatus
    status_url: str
    result_url: str
    message: str


class ReasoningJobListResponse(BaseModel):
    """Collection of asynchronous reasoning job records."""

    total: int
    jobs: list[ReasoningJobRecord]
