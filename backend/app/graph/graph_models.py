"""Typed graph node, relationship, serialization, and API schemas for Phase 5."""

import hashlib
from enum import Enum
from typing import Any

from pydantic import BaseModel, Field

from app.models.reasoning import EvidenceReference, ReasoningAssumption, RelationshipStatus


class GraphNodeType(str, Enum):
    """Permitted node labels in the attack-path knowledge graph."""

    HOST = "Host"
    SERVICE = "Service"
    VULNERABILITY = "Vulnerability"
    MISCONFIGURATION = "Misconfiguration"
    ATTACK_PATH = "AttackPath"
    EVIDENCE = "Evidence"


class GraphRelationshipType(str, Enum):
    """Permitted relationship types in the attack-path knowledge graph."""

    HOSTS = "HOSTS"
    EXPOSES = "EXPOSES"
    HAS_VULNERABILITY = "HAS_VULNERABILITY"
    HAS_MISCONFIGURATION = "HAS_MISCONFIGURATION"
    EVIDENCED_BY = "EVIDENCED_BY"
    CONTAINS_STEP = "CONTAINS_STEP"
    NEXT_STEP = "NEXT_STEP"
    POTENTIALLY_ENABLES = "POTENTIALLY_ENABLES"
    RELATED_TO = "RELATED_TO"


ATTACK_TRAVERSAL_RELATIONSHIPS: frozenset[GraphRelationshipType] = frozenset(
    {
        GraphRelationshipType.HAS_VULNERABILITY,
        GraphRelationshipType.HAS_MISCONFIGURATION,
        GraphRelationshipType.CONTAINS_STEP,
        GraphRelationshipType.NEXT_STEP,
        GraphRelationshipType.POTENTIALLY_ENABLES,
        GraphRelationshipType.RELATED_TO,
    }
)


def make_host_node_id(ip_address: str) -> str:
    """Build deterministic Host node ID."""
    return f"HOST:{ip_address.strip()}"


def make_service_node_id(ip_address: str, port: int, protocol: str) -> str:
    """Build deterministic Service node ID."""
    return f"SERVICE:{ip_address.strip()}:{port}:{protocol.strip().lower()}"


def make_vulnerability_node_id(cve_id: str) -> str:
    """Build deterministic Vulnerability node ID."""
    return f"CVE:{cve_id.strip().upper()}"


def make_misconfiguration_node_id(rule_id: str, ip_address: str, port: int) -> str:
    """Build deterministic Misconfiguration node ID."""
    return f"MISC:{rule_id.strip()}:{ip_address.strip()}:{port}"


def make_attack_path_node_id(path_id: str) -> str:
    """Build deterministic AttackPath node ID."""
    return f"ATTACK_PATH:{path_id.strip()}"


def make_evidence_node_id(
    scan_id: str,
    source_type: str,
    detail: str,
    host_ip: str | None = None,
    port: int | None = None,
    cve_id: str | None = None,
    rule_id: str | None = None,
) -> str:
    """Build deterministic Evidence node ID from canonical provenance fields."""
    raw = f"{scan_id}|{source_type}|{host_ip or ''}|{port or ''}|{cve_id or ''}|{rule_id or ''}|{detail}"
    digest = hashlib.sha256(raw.encode("utf-8")).hexdigest()[:16]
    return f"EVIDENCE:{digest}"


def make_relationship_id(
    scan_id: str,
    source_node_id: str,
    target_node_id: str,
    relationship_type: GraphRelationshipType | str,
    context: str = "",
) -> str:
    """Build deterministic relationship ID."""
    rel_name = relationship_type.value if isinstance(relationship_type, GraphRelationshipType) else str(relationship_type)
    raw = f"{scan_id}|{source_node_id}|{rel_name}|{target_node_id}|{context}"
    digest = hashlib.sha256(raw.encode("utf-8")).hexdigest()[:20]
    return f"REL:{digest}"


class GraphNode(BaseModel):
    """Typed graph node representing an asset, weakness, path, or evidence item."""

    node_id: str = Field(..., min_length=1)
    node_type: GraphNodeType
    label: str = Field(..., min_length=1)
    scan_id: str = Field(..., min_length=1)
    properties: dict[str, Any] = Field(default_factory=dict)
    created_at: str = Field(..., min_length=1)
    source: str = Field(..., min_length=1)
    confidence: str | None = None


class GraphEdge(BaseModel):
    """Typed directed relationship preserving provenance and epistemic status."""

    relationship_id: str = Field(..., min_length=1)
    source_node_id: str = Field(..., min_length=1)
    target_node_id: str = Field(..., min_length=1)
    relationship_type: GraphRelationshipType
    relationship_status: RelationshipStatus
    source: str = Field(..., min_length=1)
    evidence_references: list[EvidenceReference] = Field(default_factory=list)
    confidence: str = Field(..., pattern="^(high|medium|low)$")
    explanation: str = Field(..., min_length=1)
    scan_id: str = Field(..., min_length=1)
    properties: dict[str, Any] = Field(default_factory=dict)


class GraphStatistics(BaseModel):
    """Summary counts for a constructed attack-path knowledge graph."""

    total_nodes: int = Field(default=0, ge=0)
    total_edges: int = Field(default=0, ge=0)
    hosts: int = Field(default=0, ge=0)
    services: int = Field(default=0, ge=0)
    vulnerabilities: int = Field(default=0, ge=0)
    misconfigurations: int = Field(default=0, ge=0)
    attack_paths: int = Field(default=0, ge=0)
    evidence: int = Field(default=0, ge=0)


class SerializedGraph(BaseModel):
    """Standardized JSON representation of a NetworkX MultiDiGraph."""

    scan_id: str
    graph_type: str = "directed_multigraph"
    created_at: str
    nodes: list[GraphNode] = Field(default_factory=list)
    edges: list[GraphEdge] = Field(default_factory=list)
    statistics: GraphStatistics
    validation_warnings: list[str] = Field(default_factory=list)


class GraphValidationResult(BaseModel):
    """Outcome of validating a constructed graph against Phase 2–4 artifacts."""

    is_valid: bool
    errors: list[str] = Field(default_factory=list)
    warnings: list[str] = Field(default_factory=list)
    validated_nodes: int = 0
    validated_edges: int = 0


class AnalyzedAttackPath(BaseModel):
    """Resolved and continuity-checked attack-path assessment."""

    path_id: str
    attack_path_node_id: str
    title: str
    starting_asset: str
    affected_hosts: list[str] = Field(default_factory=list)
    resolved_node_ids: list[str] = Field(default_factory=list)
    missing_node_ids: list[str] = Field(default_factory=list)
    resolved_relationship_ids: list[str] = Field(default_factory=list)
    missing_relationships: list[str] = Field(default_factory=list)
    relevant_cves: list[str] = Field(default_factory=list)
    relevant_misconfigurations: list[str] = Field(default_factory=list)
    assumptions: list[ReasoningAssumption] = Field(default_factory=list)
    missing_evidence: list[str] = Field(default_factory=list)
    supporting_evidence: list[EvidenceReference] = Field(default_factory=list)
    path_length: int = Field(default=0, ge=0)
    continuity_valid: bool = False
    has_cycle: bool = False
    reachability_status: str = "unknown"
    is_hypothesis: bool = True
    confidence: str = "low"
    evidence_confidence: str = "low"
    relationship_confidence: str = "low"
    potential_impact: str = ""
    validation_requirements: list[str] = Field(default_factory=list)


class RiskWeightedPathResult(BaseModel):
    """Deterministic risk-weighted prioritization for an analyzed attack path."""

    path_id: str
    title: str
    path_risk_score: float = Field(..., ge=0.0, le=100.0)
    risk_category: str
    path_length: int = Field(..., ge=0)
    supporting_evidence_count: int = Field(..., ge=0)
    confidence: str
    evidence_confidence: str = "low"
    relationship_confidence: str = "low"
    phase3_reference_max_score: float | None = Field(default=None, ge=0.0, le=100.0)
    cvss_max_score: float | None = Field(default=None, ge=0.0, le=10.0)
    epss_max_score: float | None = Field(default=None, ge=0.0, le=1.0)
    kev_count: int = Field(default=0, ge=0)
    assumption_count: int = Field(default=0, ge=0)
    prioritization_explanation: str


class GraphBuildResponse(BaseModel):
    """Response returned after building and persisting a scan's knowledge graph."""

    scan_id: str
    graph_type: str = "directed_multigraph"
    neo4j_persisted: bool
    neo4j_status: str
    json_export_path: str
    statistics: GraphStatistics
    validation_warnings: list[str] = Field(default_factory=list)
    prioritized_paths: list[RiskWeightedPathResult] = Field(default_factory=list)


class HostGraphView(BaseModel):
    """Host node together with its discovered services, weaknesses, and edges."""

    host: GraphNode
    services: list[GraphNode] = Field(default_factory=list)
    vulnerabilities: list[GraphNode] = Field(default_factory=list)
    misconfigurations: list[GraphNode] = Field(default_factory=list)
    edges: list[GraphEdge] = Field(default_factory=list)


class HostsGraphResponse(BaseModel):
    """Response payload listing all host subgraphs for a scan."""

    scan_id: str
    total_hosts: int
    hosts: list[HostGraphView]


class GraphPathsResponse(BaseModel):
    """Response payload for attack paths and risk-weighted prioritizations."""

    scan_id: str
    total_paths: int
    paths: list[AnalyzedAttackPath]
    prioritized_paths: list[RiskWeightedPathResult] = Field(default_factory=list)


class GraphPathDetailResponse(BaseModel):
    """Detailed response for a single attack path with evidence and risk."""

    scan_id: str
    path: AnalyzedAttackPath
    risk_assessment: RiskWeightedPathResult | None = None
    nodes: list[GraphNode] = Field(default_factory=list)
    edges: list[GraphEdge] = Field(default_factory=list)


class GraphNodeDetailResponse(BaseModel):
    """Node inspection response including incident edges and bounded neighborhood."""

    scan_id: str
    node: GraphNode
    in_degree: int
    out_degree: int
    incoming_edges: list[GraphEdge] = Field(default_factory=list)
    outgoing_edges: list[GraphEdge] = Field(default_factory=list)
    neighbors: list[GraphNode] = Field(default_factory=list)


class GraphSummaryResponse(BaseModel):
    """Graph statistics and structural metrics response."""

    scan_id: str
    statistics: GraphStatistics
    density: float
    connected_components: int
    validation_warnings: list[str] = Field(default_factory=list)


class GraphHealthResponse(BaseModel):
    """Neo4j database connectivity check response."""

    status: str
    neo4j_connected: bool
    detail: str
