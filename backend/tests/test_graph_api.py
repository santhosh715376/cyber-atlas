"""Integration tests for Phase 5 FastAPI knowledge graph routes."""

from pathlib import Path
from unittest.mock import AsyncMock

from fastapi.testclient import TestClient

from app.api.graph_routes import get_graph_query_service
from app.graph.graph_query_service import GraphQueryService
from app.graph.graph_storage import GraphStorage
from app.graph.neo4j_client import Neo4jConnectionError
from app.graph.neo4j_repository import Neo4jGraphRepository
from app.main import app
from app.models.reasoning import SecurityReasoningResult
from app.services.reasoning_service import ReasoningStorage
from app.services.scan_storage import ScanStorage
from app.vulnerability.analysis_service import AnalysisStorage
from tests.conftest import make_default_mock_llm_responses, make_phase2_scan, make_phase3_analysis
from tests.test_neo4j_repository import _InMemoryMockNeo4jClient


def _build_api_service(
    tmp_path: Path,
    create_artifacts: bool = True,
    neo4j_down: bool = False,
) -> tuple[GraphQueryService, str]:
    scan_storage = ScanStorage(tmp_path / "scans")
    analysis_storage = AnalysisStorage(tmp_path / "analyses")
    reasoning_storage = ReasoningStorage(tmp_path / "reasoning")
    graph_storage = GraphStorage(tmp_path / "graphs")

    scan = make_phase2_scan()
    if create_artifacts:
        scan_storage.save_scan(scan)
        analysis_storage.save_analysis(make_phase3_analysis(scan.scan_id))
        defaults = make_default_mock_llm_responses()
        reasoning_storage.save_reasoning(
            SecurityReasoningResult(
                reasoning_id="r1",
                scan_id=scan.scan_id,
                target=scan.target,
                execution_status="completed",
                executed_at="2026-12-10T12:02:00+00:00",
                attack_path_candidates=defaults[next(k for k in defaults if k.__name__ == "AttackPathCandidateList")].attack_paths,
            )
        )

    mock_client = _InMemoryMockNeo4jClient()
    if neo4j_down:
        mock_client.verify_connectivity = AsyncMock(side_effect=Neo4jConnectionError("Neo4j offline"))  # type: ignore[attr-defined]
        mock_client.ensure_schema = AsyncMock(side_effect=Neo4jConnectionError("Neo4j offline"))  # type: ignore[method-assign]
    else:
        mock_client.verify_connectivity = AsyncMock(return_value=True)  # type: ignore[attr-defined]

    service = GraphQueryService(
        scan_storage=scan_storage,
        analysis_storage=analysis_storage,
        reasoning_storage=reasoning_storage,
        graph_storage=graph_storage,
        neo4j_client=mock_client,  # type: ignore[arg-type]
        neo4j_repository=Neo4jGraphRepository(mock_client),  # type: ignore[arg-type]
    )
    return service, scan.scan_id


def test_graph_api_full_lifecycle(tmp_path: Path) -> None:
    service, scan_id = _build_api_service(tmp_path)
    app.dependency_overrides[get_graph_query_service] = lambda: service

    try:
        with TestClient(app) as client:
            health_resp = client.get("/api/graph/health")
            assert health_resp.status_code == 200
            assert health_resp.json()["neo4j_connected"] is True

            build_resp = client.post(f"/api/graph/{scan_id}/build")
            assert build_resp.status_code == 201
            built = build_resp.json()
            assert built["neo4j_persisted"] is True
            assert built["statistics"]["hosts"] == 1
            assert built["statistics"]["attack_paths"] == 1

            graph_resp = client.get(f"/api/graph/{scan_id}")
            assert graph_resp.status_code == 200
            assert graph_resp.json()["graph_type"] == "directed_multigraph"

            summary_resp = client.get(f"/api/graph/{scan_id}/summary")
            assert summary_resp.status_code == 200
            assert summary_resp.json()["statistics"]["services"] == 2

            hosts_resp = client.get(f"/api/graph/{scan_id}/hosts")
            assert hosts_resp.status_code == 200
            assert hosts_resp.json()["total_hosts"] == 1

            paths_resp = client.get(f"/api/graph/{scan_id}/paths")
            assert paths_resp.status_code == 200
            assert paths_resp.json()["total_paths"] == 1

            path_detail = client.get(f"/api/graph/{scan_id}/paths/AP-1")
            assert path_detail.status_code == 200
            assert path_detail.json()["path"]["path_id"] == "AP-1"

            node_detail = client.get(f"/api/graph/{scan_id}/nodes/HOST:127.0.0.1")
            assert node_detail.status_code == 200
            assert node_detail.json()["node"]["node_id"] == "HOST:127.0.0.1"
    finally:
        app.dependency_overrides.clear()


def test_graph_api_error_handling(tmp_path: Path) -> None:
    svc_missing, scan_id = _build_api_service(tmp_path / "missing", create_artifacts=False)
    app.dependency_overrides[get_graph_query_service] = lambda: svc_missing
    try:
        with TestClient(app) as client:
            assert client.post("/api/graph/not-a-uuid/build").status_code == 400
            assert client.post(f"/api/graph/{scan_id}/build").status_code == 404
            assert client.get(f"/api/graph/{scan_id}").status_code == 404
            assert client.get(f"/api/graph/{scan_id}/summary").status_code == 404
            assert client.get(f"/api/graph/{scan_id}/hosts").status_code == 404
            assert client.get(f"/api/graph/{scan_id}/paths").status_code == 404
    finally:
        app.dependency_overrides.clear()

    svc_down, scan_id = _build_api_service(tmp_path / "down", create_artifacts=True, neo4j_down=True)
    app.dependency_overrides[get_graph_query_service] = lambda: svc_down
    try:
        with TestClient(app) as client:
            health_resp = client.get("/api/graph/health")
            assert health_resp.status_code == 200
            assert health_resp.json()["neo4j_connected"] is False

            build_resp = client.post(f"/api/graph/{scan_id}/build")
            assert build_resp.status_code == 503
    finally:
        app.dependency_overrides.clear()
