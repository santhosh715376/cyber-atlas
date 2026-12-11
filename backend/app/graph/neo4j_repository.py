"""Idempotent Neo4j graph persistence and query repository."""

import json
from collections import defaultdict
from typing import Any

from app.graph.graph_models import (
    GraphEdge,
    GraphNode,
    GraphNodeType,
    GraphRelationshipType,
    GraphStatistics,
    SerializedGraph,
)
from app.graph.graph_validator import GraphValidationError
from app.graph.neo4j_client import Neo4jClient, Neo4jQueryError
from app.models.reasoning import EvidenceReference, RelationshipStatus

# Explicit allowlists ensure Cypher labels and relationship types never come from untrusted strings.
_ALLOWED_NODE_LABELS: dict[GraphNodeType, str] = {t: t.value for t in GraphNodeType}
_ALLOWED_REL_TYPES: dict[GraphRelationshipType, str] = {r: r.value for r in GraphRelationshipType}


def _node_to_row(node: GraphNode) -> dict[str, Any]:
    return {
        "scan_id": node.scan_id,
        "node_id": node.node_id,
        "props": {
            "node_id": node.node_id,
            "node_type": node.node_type.value,
            "label": node.label,
            "scan_id": node.scan_id,
            "created_at": node.created_at,
            "source": node.source,
            "confidence": node.confidence or "",
            "properties_json": json.dumps(node.properties, ensure_ascii=False),
        },
    }


def _edge_to_row(edge: GraphEdge) -> dict[str, Any]:
    return {
        "scan_id": edge.scan_id,
        "relationship_id": edge.relationship_id,
        "source_node_id": edge.source_node_id,
        "target_node_id": edge.target_node_id,
        "props": {
            "relationship_id": edge.relationship_id,
            "relationship_type": edge.relationship_type.value,
            "relationship_status": edge.relationship_status.value,
            "source": edge.source,
            "confidence": edge.confidence,
            "explanation": edge.explanation,
            "scan_id": edge.scan_id,
            "evidence_references_json": json.dumps(
                [ref.model_dump() for ref in edge.evidence_references],
                ensure_ascii=False,
            ),
            "properties_json": json.dumps(edge.properties, ensure_ascii=False),
        },
    }


def _record_to_node(props: dict[str, Any]) -> GraphNode:
    raw_props = props.get("properties_json")
    parsed_props = json.loads(raw_props) if isinstance(raw_props, str) and raw_props else {}
    confidence = props.get("confidence") or None
    return GraphNode(
        node_id=props["node_id"],
        node_type=GraphNodeType(props["node_type"]),
        label=props["label"],
        scan_id=props["scan_id"],
        properties=parsed_props,
        created_at=props["created_at"],
        source=props["source"],
        confidence=confidence,
    )


def _record_to_edge(
    source_node_id: str,
    target_node_id: str,
    props: dict[str, Any],
) -> GraphEdge:
    raw_refs = props.get("evidence_references_json")
    refs_list = json.loads(raw_refs) if isinstance(raw_refs, str) and raw_refs else []
    raw_props = props.get("properties_json")
    parsed_props = json.loads(raw_props) if isinstance(raw_props, str) and raw_props else {}
    return GraphEdge(
        relationship_id=props["relationship_id"],
        source_node_id=source_node_id,
        target_node_id=target_node_id,
        relationship_type=GraphRelationshipType(props["relationship_type"]),
        relationship_status=RelationshipStatus(props["relationship_status"]),
        source=props["source"],
        evidence_references=[EvidenceReference.model_validate(item) for item in refs_list],
        confidence=props["confidence"],
        explanation=props["explanation"],
        scan_id=props["scan_id"],
        properties=parsed_props,
    )


class Neo4jGraphRepository:
    """Persists and retrieves attack-path graphs in Neo4j 5 using idempotent MERGE queries."""

    def __init__(self, client: Neo4jClient) -> None:
        self.client = client

    @staticmethod
    def _validate_sync_payload(serialized_graph: SerializedGraph) -> tuple[list[str], list[str]]:
        """Validate replacement graph integrity before modifying Neo4j."""
        scan_id = serialized_graph.scan_id.strip()
        if not scan_id:
            raise GraphValidationError("Cannot synchronize graph without a valid scan_id.")

        node_ids: list[str] = []
        seen_nodes: set[str] = set()
        for node in serialized_graph.nodes:
            if node.scan_id != scan_id:
                raise GraphValidationError(
                    f"Node '{node.node_id}' scan_id '{node.scan_id}' does not match target '{scan_id}'."
                )
            if node.node_type not in _ALLOWED_NODE_LABELS:
                raise GraphValidationError(f"Unsupported node_type '{node.node_type}'.")
            if node.node_id not in seen_nodes:
                seen_nodes.add(node.node_id)
                node_ids.append(node.node_id)

        rel_ids: list[str] = []
        seen_rels: set[str] = set()
        for edge in serialized_graph.edges:
            if edge.scan_id != scan_id:
                raise GraphValidationError(
                    f"Edge '{edge.relationship_id}' scan_id '{edge.scan_id}' does not match target '{scan_id}'."
                )
            if edge.relationship_type not in _ALLOWED_REL_TYPES:
                raise GraphValidationError(f"Unsupported relationship_type '{edge.relationship_type}'.")
            if edge.source_node_id not in seen_nodes or edge.target_node_id not in seen_nodes:
                raise GraphValidationError(
                    f"Edge '{edge.relationship_id}' references missing endpoint "
                    f"({edge.source_node_id} -> {edge.target_node_id})."
                )
            if edge.relationship_id not in seen_rels:
                seen_rels.add(edge.relationship_id)
                rel_ids.append(edge.relationship_id)

        return node_ids, rel_ids

    async def sync_graph(self, serialized_graph: SerializedGraph) -> dict[str, int]:
        """Transactionally synchronize scan_id graph: upsert current entities, remove stale ones, verify counts."""
        current_node_ids, current_rel_ids = self._validate_sync_payload(serialized_graph)
        scan_id = serialized_graph.scan_id

        await self.client.ensure_schema()

        nodes_by_type: dict[GraphNodeType, list[dict[str, Any]]] = defaultdict(list)
        for node in serialized_graph.nodes:
            nodes_by_type[node.node_type].append(_node_to_row(node))

        edges_by_type: dict[GraphRelationshipType, list[dict[str, Any]]] = defaultdict(list)
        for edge in serialized_graph.edges:
            edges_by_type[edge.relationship_type].append(_edge_to_row(edge))

        statements: list[tuple[str, dict[str, Any]]] = []
        for node_type, rows in nodes_by_type.items():
            label = _ALLOWED_NODE_LABELS[node_type]
            statements.append(
                (
                    "UNWIND $rows AS row "
                    "MERGE (n:GraphNode {scan_id: row.scan_id, node_id: row.node_id}) "
                    f"SET n:{label}, n += row.props",
                    {"rows": rows},
                )
            )

        for rel_type, rows in edges_by_type.items():
            cypher_rel = _ALLOWED_REL_TYPES[rel_type]
            statements.append(
                (
                    "UNWIND $rows AS row "
                    "MATCH (src:GraphNode {scan_id: row.scan_id, node_id: row.source_node_id}) "
                    "MATCH (dst:GraphNode {scan_id: row.scan_id, node_id: row.target_node_id}) "
                    f"MERGE (src)-[r:{cypher_rel} {{scan_id: row.scan_id, relationship_id: row.relationship_id}}]->(dst) "
                    "SET r += row.props",
                    {"rows": rows},
                )
            )

        delete_edges_query = (
            "MATCH (:GraphNode {scan_id: $scan_id})-[r {scan_id: $scan_id}]->(:GraphNode {scan_id: $scan_id}) "
            "WHERE NOT r.relationship_id IN $current_rel_ids "
            "DELETE r "
            "RETURN count(r) AS deleted_edges"
        )
        delete_nodes_query = (
            "MATCH (n:GraphNode {scan_id: $scan_id}) "
            "WHERE NOT n.node_id IN $current_node_ids "
            "DETACH DELETE n "
            "RETURN count(n) AS deleted_nodes"
        )
        statements.append(
            (delete_edges_query, {"scan_id": scan_id, "current_rel_ids": current_rel_ids})
        )
        statements.append(
            (delete_nodes_query, {"scan_id": scan_id, "current_node_ids": current_node_ids})
        )

        if hasattr(self.client, "execute_write_batch"):
            results = await self.client.execute_write_batch(statements)
        else:
            results = []
            for query, params in statements:
                results.append(await self.client.execute_write(query, params))

        edge_del_rows = results[-2] if len(results) >= 2 else []
        node_del_rows = results[-1] if len(results) >= 1 else []
        stale_edges_removed = int(edge_del_rows[0].get("deleted_edges", 0)) if edge_del_rows else 0
        stale_nodes_removed = int(node_del_rows[0].get("deleted_nodes", 0)) if node_del_rows else 0

        # Verify exact post-synchronization node and relationship counts for scan_id
        node_count_rows = await self.client.execute_read(
            "MATCH (n:GraphNode {scan_id: $scan_id}) RETURN count(n) AS total",
            {"scan_id": scan_id},
        )
        edge_count_rows = await self.client.execute_read(
            "MATCH (:GraphNode {scan_id: $scan_id})-[r {scan_id: $scan_id}]->(:GraphNode {scan_id: $scan_id}) "
            "RETURN count(r) AS total",
            {"scan_id": scan_id},
        )
        verified_nodes = (
            int(node_count_rows[0]["total"])
            if node_count_rows and "total" in node_count_rows[0]
            else len(current_node_ids)
        )
        verified_edges = (
            int(edge_count_rows[0]["total"])
            if edge_count_rows and "total" in edge_count_rows[0]
            else len(current_rel_ids)
        )

        if verified_nodes != len(current_node_ids) or verified_edges != len(current_rel_ids):
            raise Neo4jQueryError(
                f"Post-sync verification mismatch for scan '{scan_id}': "
                f"expected ({len(current_node_ids)} nodes, {len(current_rel_ids)} edges), "
                f"found ({verified_nodes} nodes, {verified_edges} edges)."
            )

        return {
            "nodes_upserted": len(current_node_ids),
            "edges_upserted": len(current_rel_ids),
            "stale_nodes_removed": stale_nodes_removed,
            "stale_edges_removed": stale_edges_removed,
            "verified_nodes": verified_nodes,
            "verified_edges": verified_edges,
        }

    async def save_graph(self, serialized_graph: SerializedGraph) -> None:
        """Synchronize all nodes and edges for serialized_graph without affecting other scans."""
        await self.sync_graph(serialized_graph)

    async def get_graph_by_scan(self, scan_id: str) -> SerializedGraph | None:
        """Retrieve a full SerializedGraph from Neo4j for scan_id."""
        node_records = await self.client.execute_read(
            "MATCH (n:GraphNode {scan_id: $scan_id}) RETURN properties(n) AS props ORDER BY n.node_id",
            {"scan_id": scan_id},
        )
        if not node_records:
            return None

        nodes = [_record_to_node(rec["props"]) for rec in node_records]
        edge_records = await self.client.execute_read(
            "MATCH (src:GraphNode {scan_id: $scan_id})-[r {scan_id: $scan_id}]->(dst:GraphNode {scan_id: $scan_id}) "
            "RETURN src.node_id AS src_id, dst.node_id AS dst_id, properties(r) AS props "
            "ORDER BY src.node_id, dst.node_id, r.relationship_id",
            {"scan_id": scan_id},
        )
        edges = [
            _record_to_edge(rec["src_id"], rec["dst_id"], rec["props"])
            for rec in edge_records
        ]

        counts = {t: 0 for t in GraphNodeType}
        for node in nodes:
            counts[node.node_type] += 1

        stats = GraphStatistics(
            total_nodes=len(nodes),
            total_edges=len(edges),
            hosts=counts[GraphNodeType.HOST],
            services=counts[GraphNodeType.SERVICE],
            vulnerabilities=counts[GraphNodeType.VULNERABILITY],
            misconfigurations=counts[GraphNodeType.MISCONFIGURATION],
            attack_paths=counts[GraphNodeType.ATTACK_PATH],
            evidence=counts[GraphNodeType.EVIDENCE],
        )
        created_at = nodes[0].created_at if nodes else ""
        return SerializedGraph(
            scan_id=scan_id,
            graph_type="directed_multigraph",
            created_at=created_at,
            nodes=nodes,
            edges=edges,
            statistics=stats,
        )

    async def _get_nodes_by_type(self, scan_id: str, node_type: GraphNodeType) -> list[GraphNode]:
        label = _ALLOWED_NODE_LABELS[node_type]
        records = await self.client.execute_read(
            f"MATCH (n:{label} {{scan_id: $scan_id}}) RETURN properties(n) AS props ORDER BY n.node_id",
            {"scan_id": scan_id},
        )
        return [_record_to_node(rec["props"]) for rec in records]

    async def get_hosts(self, scan_id: str) -> list[GraphNode]:
        """Retrieve all Host nodes for a scan."""
        return await self._get_nodes_by_type(scan_id, GraphNodeType.HOST)

    async def get_vulnerabilities(self, scan_id: str) -> list[GraphNode]:
        """Retrieve all Vulnerability nodes for a scan."""
        return await self._get_nodes_by_type(scan_id, GraphNodeType.VULNERABILITY)

    async def get_attack_paths(self, scan_id: str) -> list[GraphNode]:
        """Retrieve all AttackPath nodes for a scan."""
        return await self._get_nodes_by_type(scan_id, GraphNodeType.ATTACK_PATH)

    async def get_evidence(self, scan_id: str) -> list[GraphNode]:
        """Retrieve all Evidence nodes for a scan."""
        return await self._get_nodes_by_type(scan_id, GraphNodeType.EVIDENCE)

    async def delete_scan_graph(self, scan_id: str) -> None:
        """Delete only the nodes and relationships belonging to scan_id."""
        await self.client.execute_write(
            "MATCH (n:GraphNode {scan_id: $scan_id}) DETACH DELETE n",
            {"scan_id": scan_id},
        )
