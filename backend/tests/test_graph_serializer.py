"""Unit tests for GraphSerializer."""

from app.graph.graph_builder import AttackGraphBuilder
from app.graph.graph_serializer import GraphSerializer
from app.models.reasoning import SecurityReasoningResult
from tests.conftest import make_default_mock_llm_responses, make_phase2_scan, make_phase3_analysis


def test_serializes_and_reconstructs_networkx_multidigraph() -> None:
    scan = make_phase2_scan()
    analysis = make_phase3_analysis(scan.scan_id)
    defaults = make_default_mock_llm_responses()
    reasoning = SecurityReasoningResult(
        reasoning_id="r1",
        scan_id=scan.scan_id,
        target="127.0.0.1",
        execution_status="completed",
        executed_at="2026-12-10T12:02:00+00:00",
        attack_path_candidates=defaults[next(k for k in defaults if k.__name__ == "AttackPathCandidateList")].attack_paths,
    )

    nx_graph, _val, _stats = AttackGraphBuilder().build(scan, analysis, reasoning)
    serialized = GraphSerializer.to_serialized_graph(nx_graph, scan.scan_id)

    assert serialized.graph_type == "directed_multigraph"
    assert serialized.statistics.total_nodes == nx_graph.number_of_nodes()
    assert serialized.statistics.total_edges == nx_graph.number_of_edges()

    reloaded_nx = GraphSerializer.to_networkx(serialized)
    assert reloaded_nx.number_of_nodes() == nx_graph.number_of_nodes()
    assert reloaded_nx.number_of_edges() == nx_graph.number_of_edges()
