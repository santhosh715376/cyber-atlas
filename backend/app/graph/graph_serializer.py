"""Bidirectional JSON serializer for NetworkX MultiDiGraph structures."""

from datetime import datetime, timezone
from typing import Any

import networkx as nx

from app.graph.graph_models import (
    GraphEdge,
    GraphNode,
    GraphNodeType,
    GraphStatistics,
    SerializedGraph,
)


def _sanitize_json_value(value: Any) -> Any:
    """Ensure property values contain only JSON-serializable primitives, lists, or dicts."""
    if value is None or isinstance(value, (bool, int, float, str)):
        return value
    if isinstance(value, dict):
        return {str(k): _sanitize_json_value(v) for k, v in value.items()}
    if isinstance(value, (list, tuple, set)):
        return [_sanitize_json_value(item) for item in value]
    return str(value)


class GraphSerializer:
    """Converts NetworkX MultiDiGraph instances to and from SerializedGraph JSON."""

    @staticmethod
    def to_serialized_graph(
        graph: nx.MultiDiGraph,
        scan_id: str,
        validation_warnings: list[str] | None = None,
        created_at: str | None = None,
    ) -> SerializedGraph:
        """Convert a NetworkX MultiDiGraph into a validated SerializedGraph model."""
        nodes: list[GraphNode] = []
        counts = {t: 0 for t in GraphNodeType}

        for node_id in sorted(graph.nodes):
            attrs = dict(graph.nodes[node_id])
            attrs["node_id"] = attrs.get("node_id") or str(node_id)
            attrs["scan_id"] = attrs.get("scan_id") or scan_id
            attrs["properties"] = _sanitize_json_value(attrs.get("properties") or {})
            node = GraphNode.model_validate(attrs)
            nodes.append(node)
            counts[node.node_type] += 1

        edges: list[GraphEdge] = []
        raw_edges = sorted(
            graph.edges(keys=True, data=True),
            key=lambda item: (str(item[0]), str(item[1]), str(item[2])),
        )
        for u, v, key, attrs in raw_edges:
            edge_dict = dict(attrs)
            edge_dict["relationship_id"] = edge_dict.get("relationship_id") or str(key)
            edge_dict["source_node_id"] = edge_dict.get("source_node_id") or str(u)
            edge_dict["target_node_id"] = edge_dict.get("target_node_id") or str(v)
            edge_dict["scan_id"] = edge_dict.get("scan_id") or scan_id
            edge_dict["properties"] = _sanitize_json_value(edge_dict.get("properties") or {})
            edges.append(GraphEdge.model_validate(edge_dict))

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

        return SerializedGraph(
            scan_id=scan_id,
            graph_type="directed_multigraph",
            created_at=created_at or datetime.now(timezone.utc).isoformat(),
            nodes=nodes,
            edges=edges,
            statistics=stats,
            validation_warnings=list(validation_warnings or []),
        )

    @staticmethod
    def to_networkx(serialized: SerializedGraph) -> nx.MultiDiGraph:
        """Reconstruct a NetworkX MultiDiGraph from a SerializedGraph."""
        graph = nx.MultiDiGraph(scan_id=serialized.scan_id, graph_type=serialized.graph_type)
        for node in serialized.nodes:
            graph.add_node(node.node_id, **node.model_dump())
        for edge in serialized.edges:
            graph.add_edge(
                edge.source_node_id,
                edge.target_node_id,
                key=edge.relationship_id,
                **edge.model_dump(),
            )
        return graph
