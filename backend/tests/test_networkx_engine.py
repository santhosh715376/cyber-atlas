"""Unit tests for NetworkXEngine projections, traversal, shortest paths, and components."""

import networkx as nx

from app.graph.graph_models import GraphNodeType, GraphRelationshipType
from app.graph.networkx_engine import NetworkXEngine


def _sample_engine() -> NetworkXEngine:
    g = nx.MultiDiGraph(scan_id="scan-1")
    for nid, ntype in [
        ("HOST:10.0.0.1", GraphNodeType.HOST.value),
        ("SERVICE:10.0.0.1:80:tcp", GraphNodeType.SERVICE.value),
        ("CVE:CVE-2024-0001", GraphNodeType.VULNERABILITY.value),
        ("HOST:10.0.0.2", GraphNodeType.HOST.value),
    ]:
        g.add_node(nid, node_id=nid, node_type=ntype, label=nid, scan_id="scan-1")

    g.add_edge(
        "HOST:10.0.0.1",
        "SERVICE:10.0.0.1:80:tcp",
        key="r1",
        relationship_id="r1",
        relationship_type=GraphRelationshipType.HOSTS.value,
    )
    g.add_edge(
        "SERVICE:10.0.0.1:80:tcp",
        "CVE:CVE-2024-0001",
        key="r2",
        relationship_id="r2",
        relationship_type=GraphRelationshipType.HAS_VULNERABILITY.value,
    )
    g.add_edge(
        "CVE:CVE-2024-0001",
        "HOST:10.0.0.2",
        key="r3",
        relationship_id="r3",
        relationship_type=GraphRelationshipType.POTENTIALLY_ENABLES.value,
    )
    # Disconnected node
    g.add_node(
        "HOST:10.0.0.99",
        node_id="HOST:10.0.0.99",
        node_type=GraphNodeType.HOST.value,
        label="10.0.0.99",
        scan_id="scan-1",
    )
    return NetworkXEngine(g)


def test_shortest_path_respects_traversal_projection_and_disconnected_components() -> None:
    engine = _sample_engine()

    # Structural HOSTS edge is excluded from ATTACK_TRAVERSAL_RELATIONSHIPS by default
    assert engine.shortest_path("HOST:10.0.0.1", "CVE:CVE-2024-0001") is None
    # Attack traversal edges find the shortest path cleanly
    path = engine.shortest_path("SERVICE:10.0.0.1:80:tcp", "HOST:10.0.0.2")
    assert path == ["SERVICE:10.0.0.1:80:tcp", "CVE:CVE-2024-0001", "HOST:10.0.0.2"]

    reachable = engine.reachable_nodes("SERVICE:10.0.0.1:80:tcp", max_depth=4)
    assert reachable == {"CVE:CVE-2024-0001": 1, "HOST:10.0.0.2": 2}

    comps = engine.connected_components()
    assert len(comps) == 2
    assert ["HOST:10.0.0.99"] in comps


def test_degrees_centrality_density_and_neighborhood() -> None:
    engine = _sample_engine()
    assert engine.out_degree("HOST:10.0.0.1") == 1
    assert engine.in_degree("CVE:CVE-2024-0001") == 1
    assert engine.neighbors("CVE:CVE-2024-0001")["all"] == [
        "HOST:10.0.0.2",
        "SERVICE:10.0.0.1:80:tcp",
    ]
    centrality = engine.degree_centrality()
    assert "CVE:CVE-2024-0001" in centrality
    assert engine.graph_density() > 0.0
    nb = engine.get_neighborhood("CVE:CVE-2024-0001", depth=1, max_nodes=10)
    assert len(nb["nodes"]) == 3
