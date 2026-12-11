"""Unit tests for AttackPathAnalyzer including cycles and bounded traversal."""

import networkx as nx

from app.graph.attack_path_analyzer import AttackPathAnalyzer
from app.graph.graph_models import GraphNodeType, GraphRelationshipType
from app.graph.networkx_engine import NetworkXEngine
from app.models.reasoning import AttackPathCandidate, SecurityReasoningResult


def test_detects_cycles_and_prevents_repeated_nodes_in_simple_paths() -> None:
    g = nx.MultiDiGraph(scan_id="s1")
    for nid, ntype in [
        ("HOST:127.0.0.1", GraphNodeType.HOST.value),
        ("SERVICE:127.0.0.1:80:tcp", GraphNodeType.SERVICE.value),
        ("CVE:CVE-2024-38476", GraphNodeType.VULNERABILITY.value),
        ("ATTACK_PATH:AP-CYCLE", GraphNodeType.ATTACK_PATH.value),
    ]:
        g.add_node(nid, node_id=nid, node_type=ntype, label=nid, scan_id="s1", properties={"ip_address": "127.0.0.1"})

    # Create a cycle on path AP-CYCLE
    g.add_edge(
        "HOST:127.0.0.1",
        "CVE:CVE-2024-38476",
        key="e1",
        relationship_id="e1",
        relationship_type=GraphRelationshipType.POTENTIALLY_ENABLES.value,
        properties={"path_id": "AP-CYCLE"},
    )
    g.add_edge(
        "CVE:CVE-2024-38476",
        "HOST:127.0.0.1",
        key="e2",
        relationship_id="e2",
        relationship_type=GraphRelationshipType.NEXT_STEP.value,
        properties={"path_id": "AP-CYCLE"},
    )

    engine = NetworkXEngine(g)
    analyzer = AttackPathAnalyzer(max_path_length=4, max_paths=5)

    simple_paths = analyzer.find_bounded_simple_paths(
        engine, "HOST:127.0.0.1", "CVE:CVE-2024-38476"
    )
    assert simple_paths == [["HOST:127.0.0.1", "CVE:CVE-2024-38476"]]

    reasoning = SecurityReasoningResult(
        reasoning_id="r1",
        scan_id="s1",
        target="127.0.0.1",
        execution_status="completed",
        executed_at="2026-12-10T12:00:00+00:00",
        attack_path_candidates=[
            AttackPathCandidate(
                path_id="AP-CYCLE",
                title="Cyclic hypothesis",
                starting_asset="127.0.0.1",
                relevant_cves=["CVE-2024-38476"],
                confidence="low",
                potential_impact="Test cycle detection",
            )
        ],
    )
    analyzed = analyzer.analyze(engine, reasoning)
    assert len(analyzed) == 1
    assert analyzed[0].has_cycle is True
    assert analyzed[0].continuity_valid is False
    assert analyzed[0].is_hypothesis is True
