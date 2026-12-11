"""NetworkX MultiDiGraph traversal, projection, centrality, and neighborhood operations."""

from collections import deque
from typing import Any

import networkx as nx

from app.graph.graph_models import (
    ATTACK_TRAVERSAL_RELATIONSHIPS,
    GraphNodeType,
    GraphRelationshipType,
    GraphStatistics,
)


class NetworkXEngine:
    """Provides safe projections and graph algorithms over a NetworkX MultiDiGraph."""

    def __init__(self, graph: nx.MultiDiGraph | None = None) -> None:
        self.graph: nx.MultiDiGraph = graph if graph is not None else nx.MultiDiGraph()

    def build_directed_projection(
        self,
        allowed_rel_types: frozenset[GraphRelationshipType] | None = None,
    ) -> nx.DiGraph:
        """Build a simple DiGraph projection filtered by permitted relationship types."""
        projection = nx.DiGraph()
        for node_id, attrs in self.graph.nodes(data=True):
            projection.add_node(node_id, **attrs)

        for u, v, _key, attrs in self.graph.edges(keys=True, data=True):
            raw_rel = attrs.get("relationship_type")
            try:
                rel_type = GraphRelationshipType(raw_rel)
            except ValueError:
                continue
            if allowed_rel_types is not None and rel_type not in allowed_rel_types:
                continue
            if not projection.has_edge(u, v):
                projection.add_edge(u, v, **attrs)
        return projection

    def build_undirected_projection(
        self,
        allowed_rel_types: frozenset[GraphRelationshipType] | None = None,
    ) -> nx.Graph:
        """Build an undirected simple graph projection for connectivity/component analysis."""
        return self.build_directed_projection(allowed_rel_types=allowed_rel_types).to_undirected()

    def neighbors(self, node_id: str) -> dict[str, list[str]]:
        """Return incoming, outgoing, and combined unique neighbor IDs for a node."""
        if node_id not in self.graph:
            return {"predecessors": [], "successors": [], "all": []}
        preds = sorted(set(self.graph.predecessors(node_id)))
        succs = sorted(set(self.graph.successors(node_id)))
        return {
            "predecessors": preds,
            "successors": succs,
            "all": sorted(set(preds) | set(succs)),
        }

    def in_degree(self, node_id: str) -> int:
        """Return number of incoming edges for node_id (0 if absent)."""
        return int(self.graph.in_degree(node_id)) if node_id in self.graph else 0

    def out_degree(self, node_id: str) -> int:
        """Return number of outgoing edges for node_id (0 if absent)."""
        return int(self.graph.out_degree(node_id)) if node_id in self.graph else 0

    def degree_centrality(
        self,
        allowed_rel_types: frozenset[GraphRelationshipType] | None = None,
    ) -> dict[str, float]:
        """Calculate degree centrality over an explicit simple directed projection."""
        proj = self.build_directed_projection(allowed_rel_types=allowed_rel_types)
        if proj.number_of_nodes() < 2:
            return {nid: 0.0 for nid in proj.nodes}
        return {k: round(float(v), 4) for k, v in nx.degree_centrality(proj).items()}

    def connected_components(
        self,
        allowed_rel_types: frozenset[GraphRelationshipType] | None = None,
    ) -> list[list[str]]:
        """Return connected components over an undirected projection."""
        undirected = self.build_undirected_projection(allowed_rel_types=allowed_rel_types)
        return [sorted(comp) for comp in nx.connected_components(undirected)]

    def shortest_path(
        self,
        source_node_id: str,
        target_node_id: str,
        allowed_rel_types: frozenset[GraphRelationshipType] = ATTACK_TRAVERSAL_RELATIONSHIPS,
    ) -> list[str] | None:
        """Find shortest directed path using ONLY permitted attack-traversal relationships."""
        proj = self.build_directed_projection(allowed_rel_types=allowed_rel_types)
        if source_node_id not in proj or target_node_id not in proj:
            return None
        try:
            return list(nx.shortest_path(proj, source=source_node_id, target=target_node_id))
        except (nx.NetworkXNoPath, nx.NodeNotFound):
            return None

    def reachable_nodes(
        self,
        source_node_id: str,
        max_depth: int = 8,
        allowed_rel_types: frozenset[GraphRelationshipType] = ATTACK_TRAVERSAL_RELATIONSHIPS,
    ) -> dict[str, int]:
        """Return reachable node IDs and hop distances over permitted traversal edges."""
        proj = self.build_directed_projection(allowed_rel_types=allowed_rel_types)
        if source_node_id not in proj:
            return {}
        lengths = nx.single_source_shortest_path_length(
            proj, source=source_node_id, cutoff=max(1, max_depth)
        )
        return {nid: dist for nid, dist in lengths.items() if nid != source_node_id}

    def get_neighborhood(
        self,
        node_id: str,
        depth: int = 1,
        max_nodes: int = 50,
    ) -> dict[str, Any]:
        """Retrieve a bounded multi-hop neighborhood around node_id across all edges."""
        if node_id not in self.graph:
            return {"nodes": [], "edges": []}

        depth = max(1, min(depth, 5))
        max_nodes = max(1, min(max_nodes, 200))
        visited: list[str] = [node_id]
        seen: set[str] = {node_id}
        queue: deque[tuple[str, int]] = deque([(node_id, 0)])

        while queue and len(visited) < max_nodes:
            current, dist = queue.popleft()
            if dist >= depth:
                continue
            adj = sorted(
                set(self.graph.successors(current)) | set(self.graph.predecessors(current))
            )
            for nb in adj:
                if nb not in seen:
                    seen.add(nb)
                    visited.append(nb)
                    queue.append((nb, dist + 1))
                    if len(visited) >= max_nodes:
                        break

        sub = self.graph.subgraph(visited)
        nodes = [dict(attrs) for _nid, attrs in sub.nodes(data=True)]
        edges = [dict(attrs) for _u, _v, _k, attrs in sub.edges(keys=True, data=True)]
        return {"nodes": nodes, "edges": edges}

    def graph_density(self) -> float:
        """Compute directed graph density over a simple projection."""
        proj = self.build_directed_projection()
        if proj.number_of_nodes() < 2:
            return 0.0
        return round(float(nx.density(proj)), 4)

    def statistics(self) -> GraphStatistics:
        """Return node and relationship summary statistics."""
        counts = {t: 0 for t in GraphNodeType}
        for _nid, attrs in self.graph.nodes(data=True):
            try:
                counts[GraphNodeType(attrs.get("node_type"))] += 1
            except ValueError:
                pass
        return GraphStatistics(
            total_nodes=self.graph.number_of_nodes(),
            total_edges=self.graph.number_of_edges(),
            hosts=counts[GraphNodeType.HOST],
            services=counts[GraphNodeType.SERVICE],
            vulnerabilities=counts[GraphNodeType.VULNERABILITY],
            misconfigurations=counts[GraphNodeType.MISCONFIGURATION],
            attack_paths=counts[GraphNodeType.ATTACK_PATH],
            evidence=counts[GraphNodeType.EVIDENCE],
        )
