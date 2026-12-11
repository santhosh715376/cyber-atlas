"""Analyzer for validating and resolving Phase 4 attack-path candidates over NetworkX."""

import networkx as nx

from app.graph.graph_models import (
    ATTACK_TRAVERSAL_RELATIONSHIPS,
    AnalyzedAttackPath,
    GraphNodeType,
    GraphRelationshipType,
    make_attack_path_node_id,
    make_host_node_id,
    make_vulnerability_node_id,
)
from app.graph.networkx_engine import NetworkXEngine
from app.models.reasoning import AttackPathCandidate, RelationshipStatus, SecurityReasoningResult


class AttackPathAnalyzer:
    """Resolves Phase 4 attack-path candidates against the constructed NetworkX graph."""

    def __init__(self, max_path_length: int = 8, max_paths: int = 50) -> None:
        self.max_path_length = max(1, max_path_length)
        self.max_paths = max(1, max_paths)

    def find_bounded_simple_paths(
        self,
        engine: NetworkXEngine,
        source_node_id: str,
        target_node_id: str,
    ) -> list[list[str]]:
        """Discover bounded, cycle-free simple paths over permitted traversal relationships."""
        proj = engine.build_directed_projection(allowed_rel_types=ATTACK_TRAVERSAL_RELATIONSHIPS)
        if source_node_id not in proj or target_node_id not in proj:
            return []

        results: list[list[str]] = []
        for path in nx.all_simple_paths(
            proj,
            source=source_node_id,
            target=target_node_id,
            cutoff=self.max_path_length,
        ):
            results.append(list(path))
            if len(results) >= self.max_paths:
                break
        return results

    def analyze_candidate(
        self,
        candidate: AttackPathCandidate,
        engine: NetworkXEngine,
    ) -> AnalyzedAttackPath:
        """Resolve a Phase 4 AttackPathCandidate against graph nodes, edges, and continuity."""
        graph = engine.graph
        ap_node_id = make_attack_path_node_id(candidate.path_id)

        resolved_nodes: list[str] = []
        missing_nodes: list[str] = []

        start_host_id = make_host_node_id(candidate.starting_asset)
        if start_host_id in graph.nodes:
            resolved_nodes.append(start_host_id)
        else:
            missing_nodes.append(start_host_id)

        for cve in candidate.relevant_cves:
            cve_nid = make_vulnerability_node_id(cve)
            if cve_nid in graph.nodes and cve_nid not in resolved_nodes:
                resolved_nodes.append(cve_nid)
            elif cve_nid not in graph.nodes:
                missing_nodes.append(cve_nid)

        if ap_node_id in graph.nodes:
            for _u, target, _k, attrs in graph.out_edges(ap_node_id, keys=True, data=True):
                if attrs.get("relationship_type") == GraphRelationshipType.CONTAINS_STEP.value:
                    if target not in resolved_nodes:
                        resolved_nodes.append(target)

        # Inspect path-specific traversal edges recorded on the graph
        path_edges: list[tuple[str, str, str]] = []
        resolved_rel_ids: list[str] = []
        for u, v, key, attrs in graph.edges(keys=True, data=True):
            edge_props = attrs.get("properties") or {}
            rel_type = attrs.get("relationship_type")
            if edge_props.get("path_id") == candidate.path_id and rel_type in {
                GraphRelationshipType.NEXT_STEP.value,
                GraphRelationshipType.POTENTIALLY_ENABLES.value,
                GraphRelationshipType.RELATED_TO.value,
            }:
                path_edges.append((u, v, key))
                resolved_rel_ids.append(key)

        missing_relationships: list[str] = []
        if candidate.relationships and not path_edges:
            missing_relationships.append(
                "None of the proposed Phase 4 relationships resolved to grounded graph edges."
            )

        # Cycle detection and continuity check on path-specific subgraph
        has_cycle = False
        continuity_valid = len(missing_nodes) == 0 and len(missing_relationships) == 0
        if path_edges:
            sub = nx.DiGraph()
            for u, v, _k in path_edges:
                sub.add_edge(u, v)
            try:
                nx.find_cycle(sub, orientation="original")
                has_cycle = True
                continuity_valid = False
            except nx.NetworkXNoCycle:
                has_cycle = False
            if sub.number_of_nodes() > 1 and not nx.is_weakly_connected(sub):
                continuity_valid = False
                missing_relationships.append("Path edges form disconnected graph components.")

        affected_hosts: list[str] = []
        for nid in resolved_nodes:
            attrs = graph.nodes.get(nid, {})
            if attrs.get("node_type") == GraphNodeType.HOST.value:
                ip = (attrs.get("properties") or {}).get("ip_address")
                if ip and ip not in affected_hosts:
                    affected_hosts.append(ip)
        if candidate.starting_asset not in affected_hosts and start_host_id in graph.nodes:
            affected_hosts.insert(0, candidate.starting_asset)

        path_length = min(
            max(len(path_edges), max(0, len(resolved_nodes) - 1)),
            self.max_path_length,
        )

        # Compute separated evidence confidence & relationship confidence deterministically
        if not candidate.supporting_evidence:
            evidence_confidence = "low"
        elif len(candidate.supporting_evidence) >= 2 and continuity_valid:
            evidence_confidence = "high"
        else:
            evidence_confidence = "medium"

        if not path_edges:
            relationship_confidence = "low"
        else:
            statuses = {
                graph.edges[u, v, k].get("relationship_status") for u, v, k in path_edges
            }
            if statuses <= {
                RelationshipStatus.OBSERVED.value,
                RelationshipStatus.EVIDENCE_SUPPORTED.value,
            } and continuity_valid:
                relationship_confidence = "high"
            elif RelationshipStatus.HYPOTHETICAL.value in statuses:
                relationship_confidence = "low"
            else:
                relationship_confidence = "medium"

        effective_confidence = candidate.confidence
        if not candidate.supporting_evidence or not resolved_rel_ids:
            effective_confidence = "low"

        return AnalyzedAttackPath(
            path_id=candidate.path_id,
            attack_path_node_id=ap_node_id,
            title=candidate.title,
            starting_asset=candidate.starting_asset,
            affected_hosts=affected_hosts,
            resolved_node_ids=resolved_nodes,
            missing_node_ids=missing_nodes,
            resolved_relationship_ids=resolved_rel_ids,
            missing_relationships=missing_relationships,
            relevant_cves=list(candidate.relevant_cves),
            relevant_misconfigurations=list(candidate.relevant_misconfigurations),
            assumptions=list(candidate.required_assumptions),
            missing_evidence=list(candidate.missing_evidence),
            supporting_evidence=list(candidate.supporting_evidence),
            path_length=path_length,
            continuity_valid=continuity_valid,
            has_cycle=has_cycle,
            reachability_status=candidate.reachability_status,
            is_hypothesis=True,
            confidence=effective_confidence,
            evidence_confidence=evidence_confidence,
            relationship_confidence=relationship_confidence,
            potential_impact=candidate.potential_impact,
            validation_requirements=list(candidate.validation_requirements),
        )

    def analyze(
        self,
        engine: NetworkXEngine,
        reasoning_result: SecurityReasoningResult | None,
    ) -> list[AnalyzedAttackPath]:
        """Analyze all Phase 4 attack-path candidates up to max_paths."""
        if reasoning_result is None:
            return []
        analyzed: list[AnalyzedAttackPath] = []
        for candidate in reasoning_result.attack_path_candidates[: self.max_paths]:
            analyzed.append(self.analyze_candidate(candidate, engine))
        return analyzed
