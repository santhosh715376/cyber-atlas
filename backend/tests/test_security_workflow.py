"""Integration tests for the LangGraph SecurityWorkflow and ReasoningStorage."""

from pathlib import Path

import pytest

from app.agents.base_agent import InvalidLLMOutputError, OllamaUnavailableError
from app.models.reasoning import SecurityReport
from app.services.reasoning_service import ReasoningStorage, SecurityReasoningService
from app.services.scan_storage import InvalidScanIdError, ScanStorage
from app.vulnerability.analysis_service import AnalysisStorage
from app.workflows.security_workflow import SecurityWorkflow
from app.workflows.workflow_config import WorkflowConfig
from tests.conftest import (
    MockStructuredLLM,
    make_default_mock_llm_responses,
    make_phase2_scan,
    make_phase3_analysis,
)


def _setup_storages(tmp_path: Path, save_scan: bool = True, save_analysis: bool = True):
    scan_storage = ScanStorage(tmp_path / "scans")
    analysis_storage = AnalysisStorage(tmp_path / "analyses")
    reasoning_storage = ReasoningStorage(tmp_path / "reasoning")
    scan = make_phase2_scan()
    analysis = make_phase3_analysis(scan.scan_id)
    if save_scan:
        scan_storage.save_scan(scan)
    if save_analysis:
        analysis_storage.save_analysis(analysis)
    return scan.scan_id, scan_storage, analysis_storage, reasoning_storage


@pytest.mark.anyio
async def test_workflow_executes_end_to_end_and_persists_reasoning(tmp_path: Path) -> None:
    scan_id, scan_storage, analysis_storage, reasoning_storage = _setup_storages(tmp_path)
    orig_scan = (tmp_path / "scans" / f"{scan_id}.json").read_text(encoding="utf-8")
    orig_analysis = (tmp_path / "analyses" / f"{scan_id}.json").read_text(encoding="utf-8")

    llm = MockStructuredLLM(make_default_mock_llm_responses())
    workflow = SecurityWorkflow(
        config=WorkflowConfig(ollama_base_url="http://localhost:11434", ollama_model="qwen2.5:7b"),
        scan_storage=scan_storage,
        analysis_storage=analysis_storage,
        llm_client=llm,
    )
    service = SecurityReasoningService(workflow=workflow, reasoning_storage=reasoning_storage)

    result = await service.execute_reasoning(scan_id)

    assert result.execution_status == "completed"
    assert result.reconnaissance_summary is not None
    assert result.vulnerability_summary is not None
    assert len(result.attack_path_candidates) == 1
    assert len(result.risk_assessments) == 1
    assert result.security_report is not None
    assert (tmp_path / "reasoning" / f"{scan_id}.json").is_file()

    # Original Phase 2 and Phase 3 datasets must remain untouched
    assert (tmp_path / "scans" / f"{scan_id}.json").read_text(encoding="utf-8") == orig_scan
    assert (tmp_path / "analyses" / f"{scan_id}.json").read_text(encoding="utf-8") == orig_analysis


@pytest.mark.anyio
async def test_workflow_handles_missing_scan_missing_analysis_and_ollama_unavailable(
    tmp_path: Path,
) -> None:
    scan_id, scan_storage, analysis_storage, _ = _setup_storages(
        tmp_path, save_scan=False, save_analysis=False
    )
    cfg = WorkflowConfig(ollama_base_url="http://localhost:11434", ollama_model="qwen2.5:7b")

    wf_missing_scan = SecurityWorkflow(cfg, scan_storage, analysis_storage, MockStructuredLLM())
    state_missing_scan = await wf_missing_scan.run(scan_id)
    assert state_missing_scan["execution_status"] == "failed"
    assert state_missing_scan["execution_metadata"]["failure_reason"] == "missing_scan"

    scan_storage.save_scan(make_phase2_scan(scan_id))
    state_missing_analysis = await wf_missing_scan.run(scan_id)
    assert state_missing_analysis["execution_status"] == "failed"
    assert state_missing_analysis["execution_metadata"]["failure_reason"] == "missing_analysis"

    analysis_storage.save_analysis(make_phase3_analysis(scan_id))
    wf_offline = SecurityWorkflow(
        cfg,
        scan_storage,
        analysis_storage,
        MockStructuredLLM(raise_on_check=OllamaUnavailableError("Offline")),
    )
    state_offline = await wf_offline.run(scan_id)
    assert state_offline["execution_status"] == "failed"
    assert any("ollama_unavailable" in e for e in state_offline["errors"])


@pytest.mark.anyio
async def test_workflow_supports_partial_execution_when_report_agent_fails(tmp_path: Path) -> None:
    scan_id, scan_storage, analysis_storage, reasoning_storage = _setup_storages(tmp_path)
    responses = make_default_mock_llm_responses()
    responses[SecurityReport] = InvalidLLMOutputError("Bad report JSON")

    workflow = SecurityWorkflow(
        config=WorkflowConfig(ollama_base_url="http://localhost:11434", ollama_model="qwen2.5:7b"),
        scan_storage=scan_storage,
        analysis_storage=analysis_storage,
        llm_client=MockStructuredLLM(responses),
    )
    service = SecurityReasoningService(workflow=workflow, reasoning_storage=reasoning_storage)

    result = await service.execute_reasoning(scan_id)
    assert result.execution_status == "partial"
    assert len(result.attack_path_candidates) == 1
    assert result.security_report is None
    assert any("report_generation" in e for e in result.errors)
    assert (tmp_path / "reasoning" / f"{scan_id}.json").is_file()


def test_reasoning_storage_prevents_path_traversal(tmp_path: Path) -> None:
    storage = ReasoningStorage(tmp_path / "reasoning")
    with pytest.raises(InvalidScanIdError):
        storage.get_reasoning("../evil")
