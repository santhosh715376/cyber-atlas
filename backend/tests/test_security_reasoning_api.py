"""Integration tests for Phase 4 FastAPI security reasoning endpoints."""

from pathlib import Path

from fastapi.testclient import TestClient

from app.api.reasoning_routes import get_reasoning_service
from app.agents.base_agent import InvalidLLMOutputError, OllamaUnavailableError
from app.main import app
from app.models.reasoning import SecurityReport
from app.services.reasoning_service import ReasoningStorage, SecurityReasoningService
from app.services.scan_storage import ScanStorage
from app.vulnerability.analysis_service import AnalysisStorage
from app.workflows.security_workflow import SecurityWorkflow
from app.workflows.workflow_config import WorkflowConfig
from tests.conftest import (
    MockStructuredLLM,
    make_default_mock_llm_responses,
    make_phase2_scan,
    make_phase3_analysis,
)


def _build_service(
    tmp_path: Path,
    llm_client: MockStructuredLLM,
    create_scan: bool = True,
    create_analysis: bool = True,
) -> tuple[SecurityReasoningService, str]:
    scan_storage = ScanStorage(tmp_path / "scans")
    analysis_storage = AnalysisStorage(tmp_path / "analyses")
    reasoning_storage = ReasoningStorage(tmp_path / "reasoning")
    scan = make_phase2_scan()
    if create_scan:
        scan_storage.save_scan(scan)
    if create_analysis:
        analysis_storage.save_analysis(make_phase3_analysis(scan.scan_id))

    workflow = SecurityWorkflow(
        config=WorkflowConfig(ollama_base_url="http://localhost:11434", ollama_model="qwen2.5:7b"),
        scan_storage=scan_storage,
        analysis_storage=analysis_storage,
        llm_client=llm_client,
    )
    return SecurityReasoningService(workflow=workflow, reasoning_storage=reasoning_storage), scan.scan_id


def test_reasoning_api_full_lifecycle(tmp_path: Path) -> None:
    service, scan_id = _build_service(tmp_path, MockStructuredLLM(make_default_mock_llm_responses()))
    app.dependency_overrides[get_reasoning_service] = lambda: service

    try:
        with TestClient(app) as client:
            post_resp = client.post(f"/api/reasoning/{scan_id}")
            assert post_resp.status_code == 201
            created = post_resp.json()
            assert created["scan_id"] == scan_id
            assert created["execution_status"] == "completed"
            assert len(created["attack_path_candidates"]) == 1

            list_resp = client.get("/api/reasoning")
            assert list_resp.status_code == 200
            assert list_resp.json()["total"] == 1

            get_resp = client.get(f"/api/reasoning/{scan_id}")
            assert get_resp.status_code == 200
            assert get_resp.json()["scan_id"] == scan_id

            paths_resp = client.get(f"/api/reasoning/{scan_id}/attack-paths")
            assert paths_resp.status_code == 200
            assert paths_resp.json()["total_attack_paths"] == 1

            report_resp = client.get(f"/api/reasoning/{scan_id}/report")
            assert report_resp.status_code == 200
            assert "executive_summary" in report_resp.json()["security_report"]
    finally:
        app.dependency_overrides.clear()


def test_reasoning_api_error_handling_and_partial_report(tmp_path: Path) -> None:
    # 1. Missing scan / missing analysis / invalid UUID
    svc_missing, scan_id = _build_service(
        tmp_path / "case1",
        MockStructuredLLM(make_default_mock_llm_responses()),
        create_scan=False,
        create_analysis=False,
    )
    app.dependency_overrides[get_reasoning_service] = lambda: svc_missing
    try:
        with TestClient(app) as client:
            assert client.post("/api/reasoning/not-a-uuid").status_code == 400
            assert client.post(f"/api/reasoning/{scan_id}").status_code == 404
            assert client.get(f"/api/reasoning/{scan_id}").status_code == 404
            assert client.get(f"/api/reasoning/{scan_id}/attack-paths").status_code == 404
            assert client.get(f"/api/reasoning/{scan_id}/report").status_code == 404
    finally:
        app.dependency_overrides.clear()

    # 2. Ollama unavailable -> 503
    svc_offline, scan_id = _build_service(
        tmp_path / "case2",
        MockStructuredLLM(raise_on_check=OllamaUnavailableError("Ollama offline")),
    )
    app.dependency_overrides[get_reasoning_service] = lambda: svc_offline
    try:
        with TestClient(app) as client:
            assert client.post(f"/api/reasoning/{scan_id}").status_code == 503
    finally:
        app.dependency_overrides.clear()

    # 3. Partial run (report agent invalid output) -> 201 partial, /report -> 404
    partial_responses = make_default_mock_llm_responses()
    partial_responses[SecurityReport] = InvalidLLMOutputError("Invalid JSON")
    svc_partial, scan_id = _build_service(tmp_path / "case3", MockStructuredLLM(partial_responses))
    app.dependency_overrides[get_reasoning_service] = lambda: svc_partial
    try:
        with TestClient(app) as client:
            resp = client.post(f"/api/reasoning/{scan_id}")
            assert resp.status_code == 201
            assert resp.json()["execution_status"] == "partial"
            assert client.get(f"/api/reasoning/{scan_id}/report").status_code == 404
    finally:
        app.dependency_overrides.clear()
