"""Constructs a validated NetworkX MultiDiGraph from Phase 2, Phase 3, and Phase 4 outputs."""

from datetime import datetime, timezone
from typing import Any

import networkx as nx

from app.graph.graph_models import (
    GraphEdge,
    GraphNode,
    GraphNodeType,
    GraphRelationshipType,
    GraphStatistics,
    GraphValidationResult,
    make_attack_path_node_id,
    make_evidence_node_id,
    make_host_node_id,
    make_misconfiguration_node_id,
    make_relationship_id,
    make_service_node_id,
    make_vulnerability_node_id,
)
from app.graph.graph_validator import GraphValidationError, GraphValidator
from app.models.reasoning import (
    AttackPathCandidate,
    AttackPathNode,
    EvidenceReference,
    RelationshipStatus,
    SecurityReasoningResult,
)
from app.models.scan import ScanResult
from app.vulnerability.models import VulnerabilityAnalysisResult

_PHASE4_REL_MAP: dict[str, GraphRelationshipType] = {
    "HOSTS": GraphRelationshipType.HOSTS,
    "EXPOSES": GraphRelationshipType.EXPOSES,
    "HAS_VULNERABILITY": GraphRelationshipType.HAS_VULNERABILITY,
    "HAS_MISCONFIGURATION": GraphRelationshipType.HAS_MISCONFIGURATION,
    "CONTAINS_STEP": GraphRelationshipType.CONTAINS_STEP,
    "NEXT_STEP": GraphRelationshipType.NEXT_STEP,
    "POTENTIALLY_ENABLES": GraphRelationshipType.POTENTIALLY_ENABLES,
    "EXPOSES_POTENTIAL_VULNERABILITY": GraphRelationshipType.POTENTIALLY_ENABLES,
    "RELATED_TO": GraphRelationshipType.RELATED_TO,
}


class AttackGraphBuilder:
    """Builds a grounded NetworkX MultiDiGraph from Phase 2, Phase 3, and Phase 4 artifacts."""

    def __init__(self, validator: GraphValidator | None = None) -> None:
        self.validator = validator or GraphValidator()

    @staticmethod
    def _upsert_node(graph: nx.MultiDiGraph, node: GraphNode) -> None:
        if node.node_id not in graph.nodes:
            graph.add_node(node.node_id, **node.model_dump())

    @staticmethod
    def _upsert_edge(graph: nx.MultiDiGraph, edge: GraphEdge) -> None:
        if not graph.has_edge(edge.source_node_id, edge.target_node_id, key=edge.relationship_id):
            graph.add_edge(
                edge.source_node_id,
                edge.target_node_id,
                key=edge.relationship_id,
                **edge.model_dump(),
            )

    def _add_evidence_node(
        self,
        graph: nx.MultiDiGraph,
        scan_id: str,
        created_at: str,
        ref: EvidenceReference,
        source_label: str,
    ) -> str:
        ev_id = make_evidence_node_id(
            scan_id=scan_id,
            source_type=ref.source_type,
            detail=ref.detail,
            host_ip=ref.host_ip,
            port=ref.port,
            cve_id=ref.cve_id,
            rule_id=ref.rule_id,
        )
        node = GraphNode(
            node_id=ev_id,
            node_type=GraphNodeType.EVIDENCE,
            label=f"{ref.source_type}: {ref.detail[:60]}",
            scan_id=scan_id,
            properties=ref.model_dump(),
            created_at=created_at,
            source=source_label,
            confidence="high",
        )
        self._upsert_node(graph, node)
        return ev_id

    def _link_evidence(
        self,
        graph: nx.MultiDiGraph,
        scan_id: str,
        created_at: str,
        entity_node_id: str,
        ref: EvidenceReference,
        source_label: str,
    ) -> None:
        ev_id = self._add_evidence_node(graph, scan_id, created_at, ref, source_label)
        edge = GraphEdge(
            relationship_id=make_relationship_id(
                scan_id, entity_node_id, ev_id, GraphRelationshipType.EVIDENCED_BY
            ),
            source_node_id=entity_node_id,
            target_node_id=ev_id,
            relationship_type=GraphRelationshipType.EVIDENCED_BY,
            relationship_status=RelationshipStatus.OBSERVED,
            source=source_label,
            evidence_references=[ref],
            confidence="high",
            explanation=f"Provenance link to {ref.source_type} evidence.",
            scan_id=scan_id,
        )
        self._upsert_edge(graph, edge)

    @staticmethod
    def _resolve_phase4_node_id(
        node_ref: AttackPathNode,
        scan_result: ScanResult,
        analysis_result: VulnerabilityAnalysisResult,
        graph: nx.MultiDiGraph,
    ) -> str | None:
        """Resolve a Phase 4 AttackPathNode onto a canonical grounded graph node ID."""
        if node_ref.cve_id:
            candidate = make_vulnerability_node_id(node_ref.cve_id)
            return candidate if candidate in graph.nodes else None

        if node_ref.host_ip and node_ref.port:
            for host in scan_result.hosts:
                if host.ip_address == node_ref.host_ip:
                    for port_info in host.open_ports:
                        if port_info.port == node_ref.port:
                            candidate = make_service_node_id(
                                host.ip_address, port_info.port, port_info.protocol
                            )
                            if candidate in graph.nodes:
                                return candidate
            for misc in analysis_result.misconfigurations:
                if misc.host_ip == node_ref.host_ip and misc.port == node_ref.port:
                    candidate = make_misconfiguration_node_id(
                        misc.rule_id, misc.host_ip, misc.port
                    )
                    if candidate in graph.nodes:
                        return candidate

        if node_ref.host_ip:
            candidate = make_host_node_id(node_ref.host_ip)
            return candidate if candidate in graph.nodes else None

        return None

    @staticmethod
    def compute_statistics(graph: nx.MultiDiGraph) -> GraphStatistics:
        """Compute node-type and edge counts from a NetworkX MultiDiGraph."""
        counts = {t: 0 for t in GraphNodeType}
        for _nid, attrs in graph.nodes(data=True):
            try:
                counts[GraphNodeType(attrs.get("node_type"))] += 1
            except ValueError:
                pass
        return GraphStatistics(
            total_nodes=graph.number_of_nodes(),
            total_edges=graph.number_of_edges(),
            hosts=counts[GraphNodeType.HOST],
            services=counts[GraphNodeType.SERVICE],
            vulnerabilities=counts[GraphNodeType.VULNERABILITY],
            misconfigurations=counts[GraphNodeType.MISCONFIGURATION],
            attack_paths=counts[GraphNodeType.ATTACK_PATH],
            evidence=counts[GraphNodeType.EVIDENCE],
        )

    def build(
        self,
        scan_result: ScanResult,
        analysis_result: VulnerabilityAnalysisResult,
        reasoning_result: SecurityReasoningResult | None = None,
    ) -> tuple[nx.MultiDiGraph, GraphValidationResult, GraphStatistics]:
        """Build, validate, and summarize the MultiDiGraph for a scan."""
        if analysis_result.scan_id != scan_result.scan_id:
            raise GraphValidationError(
                f"Scan ID mismatch: scan={scan_result.scan_id}, analysis={analysis_result.scan_id}"
            )
        if reasoning_result is not None and reasoning_result.scan_id != scan_result.scan_id:
            raise GraphValidationError(
                f"Scan ID mismatch: scan={scan_result.scan_id}, reasoning={reasoning_result.scan_id}"
            )

        graph = nx.MultiDiGraph(scan_id=scan_result.scan_id, graph_type="directed_multigraph")
        scan_id = scan_result.scan_id
        created_at = datetime.now(timezone.utc).isoformat()
        warnings: list[str] = []

        valid_host_ips = {h.ip_address for h in scan_result.hosts}

        # 1. Host and Service nodes from Phase 2 reconnaissance
        for host in scan_result.hosts:
            host_id = make_host_node_id(host.ip_address)
            host_ref = EvidenceReference(
                source_type="nmap_scan",
                host_ip=host.ip_address,
                detail=f"Nmap host status={host.status} ({host.reason or 'observed'})",
            )
            self._upsert_node(
                graph,
                GraphNode(
                    node_id=host_id,
                    node_type=GraphNodeType.HOST,
                    label=host.ip_address,
                    scan_id=scan_id,
                    properties={
                        "ip_address": host.ip_address,
                        "hostname": host.hostname,
                        "hostnames": host.hostnames,
                        "status": host.status,
                        "reason": host.reason,
                        "addresses": [a.model_dump() for a in host.addresses],
                    },
                    created_at=created_at,
                    source="Nmap",
                    confidence="high",
                ),
            )
            self._link_evidence(graph, scan_id, created_at, host_id, host_ref, "Nmap")

            discovered_ports = host.ports if host.ports else host.open_ports
            for port_info in discovered_ports:
                svc_id = make_service_node_id(
                    host.ip_address, port_info.port, port_info.protocol
                )
                svc_ref = EvidenceReference(
                    source_type="nmap_scan",
                    host_ip=host.ip_address,
                    port=port_info.port,
                    detail=(
                        f"Nmap port {port_info.protocol}/{port_info.port} state={port_info.state} "
                        f"service={port_info.service or 'unknown'} product={port_info.product or 'unknown'}"
                    ),
                )
                self._upsert_node(
                    graph,
                    GraphNode(
                        node_id=svc_id,
                        node_type=GraphNodeType.SERVICE,
                        label=f"{port_info.port}/{port_info.protocol} ({port_info.service or 'unknown'})",
                        scan_id=scan_id,
                        properties={
                            "host_ip": host.ip_address,
                            "port": port_info.port,
                            "protocol": port_info.protocol,
                            "state": port_info.state,
                            "service": port_info.service,
                            "product": port_info.product,
                            "version": port_info.version,
                            "extrainfo": port_info.extrainfo,
                        },
                        created_at=created_at,
                        source="Nmap",
                        confidence="high" if port_info.confidence is None or port_info.confidence >= 8 else "medium",
                    ),
                )
                self._link_evidence(graph, scan_id, created_at, svc_id, svc_ref, "Nmap")

                # Structural HOSTS edge
                self._upsert_edge(
                    graph,
                    GraphEdge(
                        relationship_id=make_relationship_id(
                            scan_id, host_id, svc_id, GraphRelationshipType.HOSTS
                        ),
                        source_node_id=host_id,
                        target_node_id=svc_id,
                        relationship_type=GraphRelationshipType.HOSTS,
                        relationship_status=RelationshipStatus.OBSERVED,
                        source="Nmap",
                        evidence_references=[svc_ref],
                        confidence="high",
                        explanation=f"Host {host.ip_address} hosts {port_info.protocol}/{port_info.port}.",
                        scan_id=scan_id,
                    ),
                )

                # EXPOSES edge strictly for open ports
                if port_info.state == "open":
                    self._upsert_edge(
                        graph,
                        GraphEdge(
                            relationship_id=make_relationship_id(
                                scan_id, host_id, svc_id, GraphRelationshipType.EXPOSES
                            ),
                            source_node_id=host_id,
                            target_node_id=svc_id,
                            relationship_type=GraphRelationshipType.EXPOSES,
                            relationship_status=RelationshipStatus.OBSERVED,
                            source="Nmap",
                            evidence_references=[svc_ref],
                            confidence="high",
                            explanation=f"Host {host.ip_address} exposes open {port_info.protocol}/{port_info.port}.",
                            scan_id=scan_id,
                        ),
                    )

        # 2. Vulnerability nodes and HAS_VULNERABILITY edges from Phase 3
        for vuln in analysis_result.vulnerabilities:
            if vuln.host_ip not in valid_host_ips:
                warnings.append(
                    f"Skipped Phase 3 vulnerability '{vuln.cve_id}' referencing unknown IP '{vuln.host_ip}'."
                )
                continue

            vuln_id = make_vulnerability_node_id(vuln.cve_id)
            svc_id = make_service_node_id(vuln.host_ip, vuln.port, vuln.protocol)
            source_entity_id = svc_id if svc_id in graph.nodes else make_host_node_id(vuln.host_ip)

            self._upsert_node(
                graph,
                GraphNode(
                    node_id=vuln_id,
                    node_type=GraphNodeType.VULNERABILITY,
                    label=vuln.cve_id,
                    scan_id=scan_id,
                    properties={
                        "cve_id": vuln.cve_id,
                        "cpe": vuln.cpe,
                        "assessment_status": vuln.assessment_status.value,
                        "cvss_score": vuln.cvss.score,
                        "cvss_severity": vuln.cvss.severity,
                        "cvss_version": vuln.cvss.version,
                        "epss_score": vuln.epss.score,
                        "epss_percentile": vuln.epss.percentile,
                        "known_exploited": vuln.known_exploited,
                        "cwe_ids": vuln.cwe_ids,
                        "phase3_risk_score": vuln.risk.score if vuln.risk else None,
                        "phase3_risk_priority": vuln.risk.priority.value if vuln.risk else None,
                    },
                    created_at=created_at,
                    source=vuln.source,
                    confidence=vuln.risk.confidence if vuln.risk else "medium",
                ),
            )

            vuln_ref = EvidenceReference(
                source_type="nvd_cve",
                host_ip=vuln.host_ip,
                port=vuln.port,
                cve_id=vuln.cve_id,
                detail=f"CPE match {vuln.cpe or 'N/A'} ({vuln.match_basis})",
            )
            self._link_evidence(graph, scan_id, created_at, vuln_id, vuln_ref, vuln.source)

            self._upsert_edge(
                graph,
                GraphEdge(
                    relationship_id=make_relationship_id(
                        scan_id,
                        source_entity_id,
                        vuln_id,
                        GraphRelationshipType.HAS_VULNERABILITY,
                        context=f"{vuln.host_ip}:{vuln.port}",
                    ),
                    source_node_id=source_entity_id,
                    target_node_id=vuln_id,
                    relationship_type=GraphRelationshipType.HAS_VULNERABILITY,
                    relationship_status=RelationshipStatus.EVIDENCE_SUPPORTED,
                    source="Phase3_VulnerabilityCorrelator",
                    evidence_references=[vuln_ref],
                    confidence=vuln.risk.confidence if vuln.risk else "medium",
                    explanation=(
                        f"Service {vuln.port}/{vuln.protocol} on {vuln.host_ip} potentially matches "
                        f"{vuln.cve_id} via NVD CPE applicability."
                    ),
                    scan_id=scan_id,
                ),
            )

        # 3. Misconfiguration nodes and HAS_MISCONFIGURATION edges from Phase 3
        for misc in analysis_result.misconfigurations:
            if misc.host_ip not in valid_host_ips:
                warnings.append(
                    f"Skipped Phase 3 misconfiguration '{misc.rule_id}' referencing unknown IP '{misc.host_ip}'."
                )
                continue

            misc_id = make_misconfiguration_node_id(misc.rule_id, misc.host_ip, misc.port)
            svc_id = make_service_node_id(misc.host_ip, misc.port, misc.protocol)
            source_entity_id = svc_id if svc_id in graph.nodes else make_host_node_id(misc.host_ip)

            self._upsert_node(
                graph,
                GraphNode(
                    node_id=misc_id,
                    node_type=GraphNodeType.MISCONFIGURATION,
                    label=f"{misc.rule_id}: {misc.rule_name}",
                    scan_id=scan_id,
                    properties={
                        "rule_id": misc.rule_id,
                        "rule_name": misc.rule_name,
                        "severity": misc.severity.value,
                        "assessment_status": misc.assessment_status.value,
                        "host_ip": misc.host_ip,
                        "port": misc.port,
                        "protocol": misc.protocol,
                        "service": misc.service,
                        "validation_requirements": misc.validation_requirements,
                        "phase3_risk_score": misc.risk.score if misc.risk else None,
                    },
                    created_at=created_at,
                    source="Phase3_MisconfigurationAnalyzer",
                    confidence=misc.confidence,
                ),
            )

            misc_ref = EvidenceReference(
                source_type="misconfiguration_rule",
                host_ip=misc.host_ip,
                port=misc.port,
                rule_id=misc.rule_id,
                detail=f"{misc.rule_name} observed on {misc.protocol}/{misc.port}",
            )
            self._link_evidence(
                graph, scan_id, created_at, misc_id, misc_ref, "Phase3_MisconfigurationAnalyzer"
            )

            self._upsert_edge(
                graph,
                GraphEdge(
                    relationship_id=make_relationship_id(
                        scan_id,
                        source_entity_id,
                        misc_id,
                        GraphRelationshipType.HAS_MISCONFIGURATION,
                    ),
                    source_node_id=source_entity_id,
                    target_node_id=misc_id,
                    relationship_type=GraphRelationshipType.HAS_MISCONFIGURATION,
                    relationship_status=RelationshipStatus.REQUIRES_VALIDATION,
                    source="Phase3_MisconfigurationAnalyzer",
                    evidence_references=[misc_ref],
                    confidence=misc.confidence if misc.confidence in {"high", "medium", "low"} else "medium",
                    explanation=(
                        f"Exposure observation {misc.rule_id} on {misc.host_ip}:{misc.port}; "
                        "requires validation."
                    ),
                    scan_id=scan_id,
                ),
            )

        # 4. AttackPath nodes and validated reasoning edges from Phase 4
        if reasoning_result is None:
            warnings.append(
                "Phase 4 reasoning data unavailable; built structural and Phase 3 vulnerability graph only."
            )
        else:
            self._add_reasoning_paths(
                graph=graph,
                scan_result=scan_result,
                analysis_result=analysis_result,
                reasoning_result=reasoning_result,
                created_at=created_at,
                warnings=warnings,
            )

        validation = self.validator.validate(
            graph=graph,
            scan_result=scan_result,
            analysis_result=analysis_result,
            reasoning_result=reasoning_result,
            reject_invalid_edges=True,
        )
        validation.warnings = [*warnings, *validation.warnings]
        stats = self.compute_statistics(graph)
        return graph, validation, stats

    def _add_reasoning_paths(
        self,
        graph: nx.MultiDiGraph,
        scan_result: ScanResult,
        analysis_result: VulnerabilityAnalysisResult,
        reasoning_result: SecurityReasoningResult,
        created_at: str,
        warnings: list[str],
    ) -> None:
        scan_id = scan_result.scan_id
        valid_host_ips = {h.ip_address for h in scan_result.hosts}
        valid_cves = {v.cve_id.upper() for v in analysis_result.vulnerabilities}

        for candidate in reasoning_result.attack_path_candidates:
            if candidate.starting_asset not in valid_host_ips:
                warnings.append(
                    f"Rejected Phase 4 attack path '{candidate.path_id}': "
                    f"unknown starting_asset '{candidate.starting_asset}'."
                )
                continue

            effective_path_confidence = candidate.confidence
            if not candidate.supporting_evidence or not candidate.relationships:
                effective_path_confidence = "low"
                if candidate.confidence != "low":
                    warnings.append(
                        f"Downgraded AttackPath '{candidate.path_id}' graph confidence from "
                        f"'{candidate.confidence}' to 'low' due to missing evidence or relationships."
                    )

            ap_node_id = make_attack_path_node_id(candidate.path_id)
            self._upsert_node(
                graph,
                GraphNode(
                    node_id=ap_node_id,
                    node_type=GraphNodeType.ATTACK_PATH,
                    label=f"{candidate.path_id}: {candidate.title}",
                    scan_id=scan_id,
                    properties={
                        "path_id": candidate.path_id,
                        "title": candidate.title,
                        "starting_asset": candidate.starting_asset,
                        "intermediate_assets": candidate.intermediate_assets,
                        "target_asset": candidate.target_asset,
                        "relevant_services": candidate.relevant_services,
                        "relevant_cves": [c for c in candidate.relevant_cves if c.upper() in valid_cves],
                        "relevant_misconfigurations": candidate.relevant_misconfigurations,
                        "assumptions": [a.model_dump() for a in candidate.required_assumptions],
                        "missing_evidence": candidate.missing_evidence,
                        "reachability_status": candidate.reachability_status,
                        "validation_requirements": candidate.validation_requirements,
                        "potential_impact": candidate.potential_impact,
                        "is_hypothesis": candidate.is_hypothesis,
                    },
                    created_at=created_at,
                    source="Phase4_LangGraphReasoning",
                    confidence=effective_path_confidence,
                ),
            )

            for ev_ref in candidate.supporting_evidence:
                if ev_ref.host_ip and ev_ref.host_ip not in valid_host_ips:
                    warnings.append(
                        f"Ignored fabricated IP '{ev_ref.host_ip}' in supporting evidence for '{candidate.path_id}'."
                    )
                    continue
                if ev_ref.cve_id and ev_ref.cve_id.upper() not in valid_cves:
                    warnings.append(
                        f"Ignored unsupported CVE '{ev_ref.cve_id}' in supporting evidence for '{candidate.path_id}'."
                    )
                    continue
                self._link_evidence(
                    graph, scan_id, created_at, ap_node_id, ev_ref, "Phase4_LangGraphReasoning"
                )

            # Map Phase 4 local node IDs to grounded canonical graph node IDs
            local_to_canonical: dict[str, str] = {}
            for p4_node in candidate.nodes:
                resolved_id = self._resolve_phase4_node_id(
                    p4_node, scan_result, analysis_result, graph
                )
                if resolved_id is None:
                    warnings.append(
                        f"Ignored ungrounded node '{p4_node.node_id}' in attack path '{candidate.path_id}'."
                    )
                    continue
                local_to_canonical[p4_node.node_id] = resolved_id
                self._upsert_edge(
                    graph,
                    GraphEdge(
                        relationship_id=make_relationship_id(
                            scan_id,
                            ap_node_id,
                            resolved_id,
                            GraphRelationshipType.CONTAINS_STEP,
                            context=candidate.path_id,
                        ),
                        source_node_id=ap_node_id,
                        target_node_id=resolved_id,
                        relationship_type=GraphRelationshipType.CONTAINS_STEP,
                        relationship_status=(
                            RelationshipStatus.HYPOTHETICAL
                            if candidate.is_hypothesis
                            else RelationshipStatus.EVIDENCE_SUPPORTED
                        ),
                        source="Phase4_LangGraphReasoning",
                        evidence_references=candidate.supporting_evidence,
                        confidence=effective_path_confidence,
                        explanation=f"Attack path {candidate.path_id} references {resolved_id}.",
                        scan_id=scan_id,
                        properties={"path_id": candidate.path_id},
                    ),
                )

            # Ensure starting host is connected to AttackPath via CONTAINS_STEP even if nodes omitted
            start_host_id = make_host_node_id(candidate.starting_asset)
            if start_host_id in graph.nodes:
                start_rel_status = (
                    RelationshipStatus.HYPOTHETICAL
                    if (candidate.is_hypothesis or not candidate.supporting_evidence)
                    else RelationshipStatus.EVIDENCE_SUPPORTED
                )
                self._upsert_edge(
                    graph,
                    GraphEdge(
                        relationship_id=make_relationship_id(
                            scan_id,
                            ap_node_id,
                            start_host_id,
                            GraphRelationshipType.CONTAINS_STEP,
                            context=f"{candidate.path_id}:start",
                        ),
                        source_node_id=ap_node_id,
                        target_node_id=start_host_id,
                        relationship_type=GraphRelationshipType.CONTAINS_STEP,
                        relationship_status=start_rel_status,
                        source="Phase4_LangGraphReasoning",
                        evidence_references=candidate.supporting_evidence,
                        confidence=effective_path_confidence,
                        explanation=f"Starting asset {candidate.starting_asset} for path {candidate.path_id}.",
                        scan_id=scan_id,
                        properties={"path_id": candidate.path_id, "role": "starting_asset"},
                    ),
                )

            for rel in candidate.relationships:
                src = local_to_canonical.get(rel.source_node)
                dst = local_to_canonical.get(rel.target_node)
                if not src or not dst:
                    warnings.append(
                        f"Rejected relationship '{rel.source_node}->{rel.target_node}' in '{candidate.path_id}': "
                        "endpoint could not be resolved to a valid Phase 2/3 entity."
                    )
                    continue

                raw_rel_key = rel.relationship_type.strip().upper()
                mapped_type = _PHASE4_REL_MAP.get(raw_rel_key)
                status = rel.relationship_status
                confidence = rel.confidence
                if mapped_type is None:
                    mapped_type = GraphRelationshipType.RELATED_TO
                    status = RelationshipStatus.HYPOTHETICAL
                    confidence = "low"
                    warnings.append(
                        f"Unsupported relationship '{rel.relationship_type}' in '{candidate.path_id}' "
                        "downgraded to hypothetical RELATED_TO."
                    )

                src_host = (graph.nodes.get(src, {}).get("properties") or {}).get("ip_address") or (
                    graph.nodes.get(src, {}).get("properties") or {}
                ).get("host_ip")
                dst_host = (graph.nodes.get(dst, {}).get("properties") or {}).get("ip_address") or (
                    graph.nodes.get(dst, {}).get("properties") or {}
                ).get("host_ip")
                if src_host and dst_host and src_host != dst_host and candidate.reachability_status != "observed":
                    status = RelationshipStatus.HYPOTHETICAL
                    confidence = "low"
                    warnings.append(
                        f"Cross-host relationship '{src}->{dst}' in '{candidate.path_id}' lacks observed "
                        "reachability evidence; marked hypothetical."
                    )

                if not rel.evidence_references:
                    status = RelationshipStatus.HYPOTHETICAL
                    confidence = "low"
                    warnings.append(
                        f"Marked relationship '{src}->{dst}' in '{candidate.path_id}' as hypothetical "
                        "due to missing evidence references."
                    )

                self._upsert_edge(
                    graph,
                    GraphEdge(
                        relationship_id=make_relationship_id(
                            scan_id, src, dst, mapped_type, context=candidate.path_id
                        ),
                        source_node_id=src,
                        target_node_id=dst,
                        relationship_type=mapped_type,
                        relationship_status=status,
                        source="Phase4_LangGraphReasoning",
                        evidence_references=rel.evidence_references,
                        confidence=confidence,
                        explanation=rel.explanation,
                        scan_id=scan_id,
                        properties={"path_id": candidate.path_id},
                    ),
                )
