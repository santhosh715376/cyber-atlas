"""Unit tests for GraphQueryService operations."""

from pathlib import Path

import pytest

from app.graph.graph_models import make_host_node_id, make_vulnerability_node_id
from app.graph.graph_query_service import GraphEntityNotFoundError, GraphQueryService
from app.graph.graph_storage import GraphStorage
from app.graph.neo4j_repository import Neo4jGraphRepository
from app.models.reasoning import SecurityReasoningResult
from app.services.reasoning_service import ReasoningStorage
from app.services.scan_storage import ScanStorage
from app.vulnerability.analysis_service import AnalysisStorage
from tests.conftest import make_default_mock_llm_responses, make_phase2_scan, make_phase3_analysis
from tests.test_neo4j_repository import _InMemoryMockNeo4jClient


def _setup_query_service(tmp_path: Path) -> tuple[GraphQueryService, str]:
    scan_storage = ScanStorage(tmp_path / "scans")
    analysis_storage = AnalysisStorage(tmp_path / "analyses")
    reasoning_storage = ReasoningStorage(tmp_path / "reasoning")
    graph_storage = GraphStorage(tmp_path / "graphs")

    scan = make_phase2_scan()
    analysis = make_phase3_analysis(scan.scan_id)
    defaults = make_default_mock_llm_responses()
    reasoning = SecurityReasoningResult(
        reasoning_id="r1",
        scan_id=scan.scan_id,
        target=scan.target,
        execution_status="completed",
        executed_at="2026-12-10T12:02:00+00:00",
        attack_path_candidates=defaults[next(k for k in defaults if k.__name__ == "AttackPathCandidateList")].attack_paths,
    )
    scan_storage.save_scan(scan)
    analysis_storage.save_analysis(analysis)
    reasoning_storage.save_reasoning(reasoning)

    mock_client = _InMemoryMockNeo4jClient()
    service = GraphQueryService(
        scan_storage=scan_storage,
        analysis_storage=analysis_storage,
        reasoning_storage=reasoning_storage,
        graph_storage=graph_storage,
        neo4j_client=mock_client,  # type: ignore[arg-type]
        neo4j_repository=Neo4jGraphRepository(mock_client),  # type: ignore[arg-type]
    )
    return service, scan.scan_id


@pytest.mark.anyio
async def test_graph_query_service_operations(tmp_path: Path) -> None:
    service, scan_id = _setup_query_service(tmp_path)
    build_resp = await service.build_and_persist_graph(scan_id, persist_to_neo4j=True)
    assert build_resp.neo4j_persisted is True
    assert build_resp.statistics.hosts == 1
    assert build_resp.statistics.attack_paths == 1

    overview = service.get_graph_overview(scan_id)
    assert overview.connected_components >= 1

    hosts = service.get_hosts(scan_id)
    assert hosts.total_hosts == 1
    assert len(hosts.hosts[0].services) == 2

    assert len(service.get_host_services(scan_id, "127.0.0.1")) == 2
    assert len(service.get_host_vulnerabilities(scan_id, "127.0.0.1")) == 1
    assert len(service.get_host_misconfigurations(scan_id, "127.0.0.1")) == 1

    cve_node_id = make_vulnerability_node_id("CVE-2024-38476")
    assert len(service.get_finding_evidence(scan_id, cve_node_id)) == 1

    node_detail = service.get_node_relationships(scan_id, make_host_node_id("127.0.0.1"))
    assert node_detail.out_degree >= 2

    nb = service.get_neighborhood(scan_id, cve_node_id, depth=1)
    assert len(nb["nodes"]) >= 2

    paths = service.get_attack_paths(scan_id)
    assert paths.total_paths == 1
    assert len(paths.prioritized_paths) == 1

    detail = service.get_path_detail(scan_id, "AP-1")
    assert detail.path.path_id == "AP-1"

    with pytest.raises(GraphEntityNotFoundError):
        service.get_path_detail(scan_id, "AP-NONEXISTENT")
