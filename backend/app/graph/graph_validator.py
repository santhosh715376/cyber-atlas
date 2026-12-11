"""Validation engine for NetworkX attack-path knowledge graphs."""

import networkx as nx

from app.graph.graph_models import (
    GraphNodeType,
    GraphRelationshipType,
    GraphValidationResult,
)
from app.models.reasoning import RelationshipStatus, SecurityReasoningResult
from app.models.scan import ScanResult
from app.vulnerability.models import VulnerabilityAnalysisResult

_EXPECTED_ID_PREFIX: dict[GraphNodeType, str] = {
    GraphNodeType.HOST: "HOST:",
    GraphNodeType.SERVICE: "SERVICE:",
    GraphNodeType.VULNERABILITY: "CVE:",
    GraphNodeType.MISCONFIGURATION: "MISC:",
    GraphNodeType.ATTACK_PATH: "ATTACK_PATH:",
    GraphNodeType.EVIDENCE: "EVIDENCE:",
}

_REASONING_REL_TYPES: frozenset[GraphRelationshipType] = frozenset(
    {
        GraphRelationshipType.CONTAINS_STEP,
        GraphRelationshipType.NEXT_STEP,
        GraphRelationshipType.POTENTIALLY_ENABLES,
        GraphRelationshipType.RELATED_TO,
    }
)


class GraphValidationError(ValueError):
    """Raised when a constructed or loaded graph violates structural or grounding rules."""


class GraphValidator:
    """Validates graph nodes, edges, IDs, scan consistency, and Phase 2–4 evidence grounding."""

    def validate(
        self,
        graph: nx.MultiDiGraph,
        scan_result: ScanResult,
        analysis_result: VulnerabilityAnalysisResult,
        reasoning_result: SecurityReasoningResult | None = None,
        reject_invalid_edges: bool = True,
    ) -> GraphValidationResult:
        """Validate graph entities against Phase 2, Phase 3, and Phase 4 ground truth."""
        errors: list[str] = []
        warnings: list[str] = []
        expected_scan_id = scan_result.scan_id

        valid_host_ips = {h.ip_address for h in scan_result.hosts if h.ip_address}
        valid_services = {
            (h.ip_address, p.port, p.protocol.lower())
            for h in scan_result.hosts
            for p in (h.ports or h.open_ports)
        }
        valid_cves = {v.cve_id.upper() for v in analysis_result.vulnerabilities if v.cve_id}
        valid_miscs = {
            (m.rule_id, m.host_ip, m.port) for m in analysis_result.misconfigurations
        }
        valid_paths = (
            {p.path_id for p in reasoning_result.attack_path_candidates}
            if reasoning_result is not None
            else set()
        )

        validated_nodes = 0
        for node_id, attrs in list(graph.nodes(data=True)):
            validated_nodes += 1
            raw_type = attrs.get("node_type")
            try:
                node_type = GraphNodeType(raw_type)
            except ValueError:
                errors.append(f"Invalid node_type '{raw_type}' on node '{node_id}'.")
                continue

            expected_prefix = _EXPECTED_ID_PREFIX[node_type]
            if not str(node_id).startswith(expected_prefix):
                errors.append(
                    f"Node ID '{node_id}' does not match required prefix '{expected_prefix}'."
                )

            if attrs.get("scan_id") != expected_scan_id:
                errors.append(
                    f"Node '{node_id}' has inconsistent scan_id '{attrs.get('scan_id')}' "
                    f"(expected '{expected_scan_id}')."
                )

            props = attrs.get("properties") or {}
            if node_type == GraphNodeType.HOST:
                ip = props.get("ip_address") or str(node_id).removeprefix("HOST:")
                if ip not in valid_host_ips:
                    errors.append(f"Host node '{node_id}' references unknown IP '{ip}'.")
            elif node_type == GraphNodeType.SERVICE:
                ip = props.get("host_ip")
                port = props.get("port")
                proto = str(props.get("protocol") or "").lower()
                if (ip, port, proto) not in valid_services:
                    errors.append(
                        f"Service node '{node_id}' references undiscovered service ({ip}, {port}, {proto})."
                    )
            elif node_type == GraphNodeType.VULNERABILITY:
                cve_id = str(props.get("cve_id") or str(node_id).removeprefix("CVE:")).upper()
                if cve_id not in valid_cves:
                    errors.append(
                        f"Vulnerability node '{node_id}' references unsupported CVE '{cve_id}'."
                    )
            elif node_type == GraphNodeType.MISCONFIGURATION:
                rule_id = props.get("rule_id")
                ip = props.get("host_ip")
                port = props.get("port")
                if (rule_id, ip, port) not in valid_miscs:
                    errors.append(
                        f"Misconfiguration node '{node_id}' references unknown finding ({rule_id}, {ip}, {port})."
                    )
            elif node_type == GraphNodeType.ATTACK_PATH:
                path_id = props.get("path_id") or str(node_id).removeprefix("ATTACK_PATH:")
                if path_id not in valid_paths:
                    errors.append(
                        f"AttackPath node '{node_id}' has no supporting Phase 4 reasoning record."
                    )
                else:
                    starting_asset = props.get("starting_asset")
                    if starting_asset and starting_asset not in valid_host_ips:
                        errors.append(
                            f"AttackPath node '{node_id}' references unknown starting_asset '{starting_asset}'."
                        )
                    for cve in props.get("relevant_cves") or []:
                        if str(cve).upper() not in valid_cves:
                            errors.append(
                                f"AttackPath node '{node_id}' references unsupported CVE '{cve}'."
                            )
                    if props.get("reachability_status") not in {"observed", "unknown"}:
                        warnings.append(
                            f"AttackPath node '{node_id}' has unrecognized reachability_status "
                            f"'{props.get('reachability_status')}'."
                        )
                    if props.get("is_hypothesis", True) and not (props.get("assumptions") or []):
                        warnings.append(
                            f"AttackPath node '{node_id}' is a hypothesis without explicit assumptions."
                        )

        validated_edges = 0
        edges_to_remove: list[tuple[str, str, str]] = []

        for u, v, key, attrs in list(graph.edges(keys=True, data=True)):
            validated_edges += 1
            if u not in graph.nodes or v not in graph.nodes:
                errors.append(f"Edge '{key}' has missing endpoint ({u} -> {v}).")
                edges_to_remove.append((u, v, key))
                continue

            raw_rel = attrs.get("relationship_type")
            try:
                rel_type = GraphRelationshipType(raw_rel)
            except ValueError:
                errors.append(f"Edge '{key}' has invalid relationship_type '{raw_rel}'.")
                edges_to_remove.append((u, v, key))
                continue

            if attrs.get("scan_id") != expected_scan_id:
                errors.append(
                    f"Edge '{key}' has inconsistent scan_id '{attrs.get('scan_id')}'."
                )
                edges_to_remove.append((u, v, key))
                continue

            if rel_type in _REASONING_REL_TYPES and reasoning_result is None:
                errors.append(
                    f"Relationship '{key}' ({rel_type.value}) lacks Phase 4 reasoning data."
                )
                edges_to_remove.append((u, v, key))
                continue

            # Validate evidence references on non-EVIDENCED_BY edges
            refs = attrs.get("evidence_references") or []
            for ref in refs:
                ref_ip = ref.get("host_ip") if isinstance(ref, dict) else getattr(ref, "host_ip", None)
                ref_cve = ref.get("cve_id") if isinstance(ref, dict) else getattr(ref, "cve_id", None)
                if ref_ip and ref_ip not in valid_host_ips:
                    errors.append(f"Edge '{key}' evidence references unknown IP '{ref_ip}'.")
                    edges_to_remove.append((u, v, key))
                    break
                if ref_cve and str(ref_cve).upper() not in valid_cves:
                    errors.append(f"Edge '{key}' evidence references unsupported CVE '{ref_cve}'.")
                    edges_to_remove.append((u, v, key))
                    break

            if (u, v, key) in edges_to_remove:
                continue

            # Cross-host traversal relationships must remain hypothetical without reachability proof
            if rel_type in {
                GraphRelationshipType.NEXT_STEP,
                GraphRelationshipType.POTENTIALLY_ENABLES,
                GraphRelationshipType.RELATED_TO,
            }:
                u_props = (graph.nodes.get(u, {}) or {}).get("properties") or {}
                v_props = (graph.nodes.get(v, {}) or {}).get("properties") or {}
                u_ip = u_props.get("ip_address") or u_props.get("host_ip")
                v_ip = v_props.get("ip_address") or v_props.get("host_ip")
                if u_ip and v_ip and u_ip != v_ip and attrs.get("relationship_status") != RelationshipStatus.HYPOTHETICAL.value:
                    attrs["relationship_status"] = RelationshipStatus.HYPOTHETICAL.value
                    attrs["confidence"] = "low"
                    warnings.append(
                        f"Cross-host relationship '{key}' ({u} -> {v}) lacks reachability proof; downgraded to hypothetical."
                    )

            if rel_type != GraphRelationshipType.EVIDENCED_BY and not refs:
                current_status = attrs.get("relationship_status")
                if current_status not in {
                    RelationshipStatus.HYPOTHETICAL.value,
                    RelationshipStatus.REQUIRES_VALIDATION.value,
                }:
                    attrs["relationship_status"] = RelationshipStatus.HYPOTHETICAL.value
                    attrs["confidence"] = "low"
                warnings.append(
                    f"Relationship '{key}' ({u} -[{rel_type.value}]-> {v}) lacks evidence_references; "
                    "marked as hypothetical."
                )

        if reject_invalid_edges:
            for u, v, key in edges_to_remove:
                if graph.has_edge(u, v, key=key):
                    graph.remove_edge(u, v, key=key)

        return GraphValidationResult(
            is_valid=len(errors) == 0,
            errors=errors,
            warnings=warnings,
            validated_nodes=validated_nodes,
            validated_edges=validated_edges,
        )
