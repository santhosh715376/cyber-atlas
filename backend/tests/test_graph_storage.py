"""Unit tests for atomic GraphStorage persistence and reload."""

from pathlib import Path

import pytest

from app.graph.graph_builder import AttackGraphBuilder
from app.graph.graph_serializer import GraphSerializer
from app.graph.graph_storage import GraphNotFoundError, GraphStorage
from app.services.scan_storage import InvalidScanIdError
from tests.conftest import make_phase2_scan, make_phase3_analysis


def test_save_and_reload_graph_json(tmp_path: Path) -> None:
    scan = make_phase2_scan()
    analysis = make_phase3_analysis(scan.scan_id)
    nx_graph, _val, _stats = AttackGraphBuilder().build(scan, analysis, reasoning_result=None)
    serialized = GraphSerializer.to_serialized_graph(nx_graph, scan.scan_id)

    storage = GraphStorage(tmp_path / "graphs")
    saved_path = storage.save_graph(serialized)
    assert saved_path.is_file()
    assert list((tmp_path / "graphs").glob("*.tmp")) == []

    reloaded = storage.load_graph(scan.scan_id)
    assert reloaded.scan_id == scan.scan_id
    assert reloaded.statistics.total_nodes == serialized.statistics.total_nodes

    reloaded_nx = storage.load_networkx_graph(scan.scan_id)
    assert reloaded_nx.number_of_nodes() == nx_graph.number_of_nodes()


def test_graph_storage_rejects_path_traversal_and_missing_scan(tmp_path: Path) -> None:
    storage = GraphStorage(tmp_path / "graphs")
    with pytest.raises(InvalidScanIdError):
        storage.load_graph("../evil")
    with pytest.raises(GraphNotFoundError):
        storage.load_graph("99999999-9999-9999-9999-999999999999")
