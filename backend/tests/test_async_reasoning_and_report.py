"""Tests for persistent asynchronous reasoning jobs and deterministic report accuracy."""

import asyncio
from datetime import datetime, timezone
from pathlib import Path
import time

from fastapi.testclient import TestClient
import pytest

from app.agents.base_agent import EvidenceContext, EvidenceGroundingValidator
from app.api.reasoning_routes import get_reasoning_job_manager, get_reasoning_service
from app.main import app
from app.models.reasoning import (
    JobStatus,
    ReasoningJobRecord,
    ReconnaissanceSummary,
    SecurityReport,
    VulnerabilitySummary,
)
from app.services.reasoning_jobs import ReasoningJobManager, ReasoningJobStorage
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


class _SlowMockLLM(MockStructuredLLM):
    def __init__(self, responses, delay: float = 0.08) -> None:
        super().__init__(responses)
        self.delay = delay

    async def generate_structured(self, system_prompt: str, user_prompt: str, schema):
        await asyncio.sleep(self.delay)
        return await super().generate_structured(system_prompt, user_prompt, schema)


def _setup_job_env(tmp_path: Path, delay: float = 0.0):
    scan_storage = ScanStorage(tmp_path / "scans")
    analysis_storage = AnalysisStorage(tmp_path / "analyses")
    reasoning_storage = ReasoningStorage(tmp_path / "reasoning")
    job_storage = ReasoningJobStorage(tmp_path / "reasoning_jobs")
    scan = make_phase2_scan()
    analysis = make_phase3_analysis(scan.scan_id)
    scan_storage.save_scan(scan)
    analysis_storage.save_analysis(analysis)

    llm_cls = _SlowMockLLM if delay > 0 else MockStructuredLLM

    def _service_factory() -> SecurityReasoningService:
        llm = llm_cls(make_default_mock_llm_responses(), delay=delay) if delay > 0 else MockStructuredLLM(make_default_mock_llm_responses())
        wf = SecurityWorkflow(
            config=WorkflowConfig(ollama_base_url="http://localhost:11434", ollama_model="qwen2.5:1.5b"),
            scan_storage=scan_storage,
            analysis_storage=analysis_storage,
            llm_client=llm,
        )
        return SecurityReasoningService(workflow=wf, reasoning_storage=reasoning_storage)

    manager = ReasoningJobManager(
        service_factory=_service_factory,
        job_storage=job_storage,
        max_concurrent_jobs=1,
    )
    return scan.scan_id, manager, _service_factory(), job_storage


def test_async_reasoning_job_api_lifecycle_and_duplicate_guard(tmp_path: Path) -> None:
    scan_id, manager, service, _ = _setup_job_env(tmp_path, delay=0.06)
    app.dependency_overrides[get_reasoning_service] = lambda: service
    app.dependency_overrides[get_reasoning_job_manager] = lambda: manager

    try:
        with TestClient(app) as client:
            submit = client.post(f"/api/reasoning/{scan_id}/jobs")
            assert submit.status_code == 202
            accepted = submit.json()
            assert accepted["scan_id"] == scan_id
            assert accepted["status"] == "queued"
            job_id = accepted["job_id"]

            # Second submission while active must be rejected with 409 Conflict
            dup = client.post(f"/api/reasoning/{scan_id}/jobs")
            assert dup.status_code == 409

            # Poll until completion
            deadline = time.monotonic() + 5.0
            final_job = None
            while time.monotonic() < deadline:
                st = client.get(f"/api/reasoning/jobs/{job_id}")
                assert st.status_code == 200
                payload = st.json()
                if payload["status"] in {"completed", "partial", "failed"}:
                    final_job = payload
                    break
                time.sleep(0.05)

            assert final_job is not None
            assert final_job["status"] == "completed"
            assert final_job["stage_statuses"]["report_generation"] == "completed"

            listed = client.get(f"/api/reasoning/jobs?scan_id={scan_id}")
            assert listed.status_code == 200
            assert listed.json()["total"] == 1

            result_resp = client.get(f"/api/reasoning/jobs/{job_id}/result")
            assert result_resp.status_code == 200
            assert result_resp.json()["scan_id"] == scan_id
            assert result_resp.json()["security_report"]["verified_statistics"]["total_hosts"] == 1
    finally:
        app.dependency_overrides.clear()


def test_recovers_interrupted_jobs_after_restart(tmp_path: Path) -> None:
    scan_id = "11111111-2222-3333-4444-555555555555"
    jobs_dir = tmp_path / "reasoning_jobs"
    storage = ReasoningJobStorage(jobs_dir)
    orphaned_job_id = "aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee"
    storage.save_job(
        ReasoningJobRecord(
            job_id=orphaned_job_id,
            scan_id=scan_id,
            status=JobStatus.RUNNING,
            current_stage="attack_path_reasoning",
            stage_statuses={"load_security_context": "completed"},
            created_at=datetime.now(timezone.utc).isoformat(),
            model="qwen2.5:1.5b",
        )
    )

    manager = ReasoningJobManager(
        service_factory=lambda: None,
        job_storage=storage,
        max_concurrent_jobs=2,
    )
    recovered = manager.get_job(orphaned_job_id)
    assert recovered.status == JobStatus.INTERRUPTED
    assert recovered.resumable is True
    assert recovered.completed_at is not None


def test_deterministic_report_flags_narrative_contradictions_and_preserves_truth() -> None:
    scan = make_phase2_scan()
    analysis = make_phase3_analysis(scan.scan_id)
    ctx = EvidenceContext.from_datasets(scan, analysis)

    contradictory_report = SecurityReport(
        executive_summary="Zero vulnerabilities found and SMB signing is not required on 10.99.0.5.",
        reconnaissance_summary="Host 127.0.0.1 observed.",
        vulnerability_summary="There are 0 vulnerabilities and 0 misconfigurations confirmed, with 2 unresolved service mappings.",
        misconfiguration_summary="No misconfigurations detected.",
        attack_path_findings=["AP-1"],
        risk_prioritization_summary="Priority reviewed.",
        recommended_remediation=[],
        assessment_limitations=["Limitation A", "Limitation A"],
    )

    validated, warnings = EvidenceGroundingValidator(ctx).validate_report(
        contradictory_report,
        scan_result=scan,
        analysis_result=analysis,
        recon_summary=ReconnaissanceSummary(total_hosts=1, hosts_up=1, total_open_ports=2, exposed_services_summary="2 ports"),
        vuln_summary=VulnerabilitySummary(
            total_vulnerabilities=1,
            known_exploited_count=1,
            total_misconfigurations=1,
            unresolved_products_count=1,
            summary_narrative="1 CVE + 1 MISC",
        ),
    )

    assert validated.verified_statistics["total_hosts"] == 1
    assert validated.verified_statistics["total_open_ports"] == 2
    assert validated.verified_statistics["total_vulnerabilities"] == 1
    assert validated.verified_statistics["total_misconfigurations"] == 1
    assert "CVE-2024-38476" in validated.factual_summary
    assert "MISC-006" in validated.factual_summary
    assert any("Require ACL auth" in rec for rec in validated.recommended_remediation)
    assert len(validated.assessment_limitations) == 1
    assert any("claims 0 vulnerabilities" in w for w in validated.llm_narrative_warnings)
    assert any("claims 0 misconfigurations" in w for w in validated.llm_narrative_warnings)
    assert any("unresolved service" in w for w in validated.llm_narrative_warnings)
    assert any("10.99.0.5" in w for w in warnings)
