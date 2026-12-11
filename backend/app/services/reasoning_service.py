"""Persistent storage and service orchestration for Phase 4 security reasoning."""

from collections.abc import Awaitable, Callable
import json
from typing import Any
import uuid
from datetime import datetime, timezone
from pathlib import Path

from pydantic import ValidationError

from app.agents.base_agent import (
    InvalidLLMOutputError,
    OllamaModelMissingError,
    OllamaUnavailableError,
    StructuredLLMProtocol,
)
from app.config import Settings
from app.models.reasoning import (
    AttackPathCandidate,
    AttackPathsResponse,
    ReasoningListItem,
    ReasoningListResponse,
    ReconnaissanceSummary,
    ReportResponse,
    RiskAssessment,
    SecurityReasoningResult,
    SecurityReport,
    VulnerabilitySummary,
)
from app.services.scan_storage import InvalidScanIdError, ScanNotFoundError, ScanStorage
from app.vulnerability.analysis_service import AnalysisStorage
from app.vulnerability.cache_manager import atomic_write_text
from app.vulnerability.exceptions import AnalysisNotFoundError
from app.workflows.security_workflow import SecurityWorkflow


class ReasoningStorageError(Exception):
    """Base exception for Phase 4 reasoning storage failures."""


class ReasoningNotFoundError(ReasoningStorageError):
    """Raised when no reasoning output exists for a given scan ID."""


class ReasoningWorkflowExecutionError(Exception):
    """Raised when the LangGraph workflow fails fatally during execution."""


class ReasoningStorage:
    """Stores and retrieves completed SecurityReasoningResult JSON files atomically."""

    def __init__(self, reasoning_dir: Path) -> None:
        self.reasoning_dir = Path(reasoning_dir)

    def _ensure_dir(self) -> Path:
        self.reasoning_dir.mkdir(parents=True, exist_ok=True)
        return self.reasoning_dir.resolve()

    def _resolve_path(self, scan_id: str) -> Path:
        canonical_id = ScanStorage.validate_scan_id(scan_id)
        base_dir = self._ensure_dir()
        target_path = (base_dir / f"{canonical_id}.json").resolve()
        if target_path.parent != base_dir:
            raise InvalidScanIdError("Resolved reasoning path escapes configured directory.")
        return target_path

    def save_reasoning(self, result: SecurityReasoningResult) -> Path:
        """Atomically persist reasoning JSON to datasets/reasoning/{scan_id}.json."""
        target_path = self._resolve_path(result.scan_id)
        try:
            return atomic_write_text(target_path, result.model_dump_json(indent=2))
        except OSError as exc:
            raise ReasoningStorageError(
                f"Failed to persist reasoning result for scan '{result.scan_id}': {exc}"
            ) from exc

    def get_reasoning(self, scan_id: str) -> SecurityReasoningResult:
        """Load and validate a persisted SecurityReasoningResult by scan UUID."""
        target_path = self._resolve_path(scan_id)
        if not target_path.is_file():
            raise ReasoningNotFoundError(f"Reasoning output for scan '{scan_id}' not found.")
        try:
            return SecurityReasoningResult.model_validate_json(
                target_path.read_text(encoding="utf-8")
            )
        except (OSError, ValidationError, ValueError) as exc:
            raise ReasoningStorageError(
                f"Failed to read stored reasoning output for scan '{scan_id}': {exc}"
            ) from exc

    def list_reasoning(self) -> list[ReasoningListItem]:
        """List all persisted reasoning results ordered newest-first."""
        base_dir = self._ensure_dir()
        items: list[ReasoningListItem] = []

        for file_path in base_dir.glob("*.json"):
            try:
                ScanStorage.validate_scan_id(file_path.stem)
                raw = json.loads(file_path.read_text(encoding="utf-8"))
                record = SecurityReasoningResult.model_validate(raw)
            except (Exception,):  # noqa: BLE001
                continue

            items.append(
                ReasoningListItem(
                    reasoning_id=record.reasoning_id,
                    scan_id=record.scan_id,
                    target=record.target,
                    execution_status=record.execution_status,
                    executed_at=record.executed_at,
                    model=record.model_info.get("model"),
                    attack_path_count=len(record.attack_path_candidates),
                    risk_assessment_count=len(record.risk_assessments),
                )
            )

        items.sort(key=lambda item: item.executed_at, reverse=True)
        return items


class SecurityReasoningService:
    """Coordinates LangGraph security reasoning execution, storage, and queries."""

    def __init__(
        self,
        workflow: SecurityWorkflow,
        reasoning_storage: ReasoningStorage,
    ) -> None:
        self.workflow = workflow
        self.reasoning_storage = reasoning_storage

    @classmethod
    def from_settings(
        cls,
        settings: Settings,
        llm_client: StructuredLLMProtocol | None = None,
    ) -> "SecurityReasoningService":
        """Build a SecurityReasoningService wired from application Settings."""
        workflow = SecurityWorkflow.from_settings(settings, llm_client=llm_client)
        storage = ReasoningStorage(reasoning_dir=settings.REASONING_DIR)
        return cls(workflow=workflow, reasoning_storage=storage)

    async def execute_reasoning(
        self,
        scan_id: str,
        on_stage_update: Callable[[str, dict[str, Any]], Awaitable[None] | None] | None = None,
    ) -> SecurityReasoningResult:
        """Execute the LangGraph workflow and persist completed/partial reasoning results."""
        canonical_id = ScanStorage.validate_scan_id(scan_id)
        final_state = await self.workflow.run_with_progress(
            canonical_id,
            on_stage_update=on_stage_update,
        )

        metadata = final_state.get("execution_metadata", {})
        failure_reason = metadata.get("failure_reason")
        errors = final_state.get("errors", [])
        status = final_state.get("execution_status", "failed")

        if failure_reason == "missing_scan":
            raise ScanNotFoundError(f"Scan '{canonical_id}' was not found.")
        if failure_reason == "missing_analysis":
            raise AnalysisNotFoundError(
                f"Phase 3 vulnerability analysis for scan '{canonical_id}' was not found."
            )

        if status == "failed":
            error_types = set(metadata.get("error_types", []))
            err_msg = "; ".join(errors) if errors else "LangGraph reasoning workflow failed."
            if "ollama_unavailable" in error_types:
                raise OllamaUnavailableError(err_msg)
            if "model_missing" in error_types:
                raise OllamaModelMissingError(err_msg)
            if "invalid_llm_output" in error_types:
                raise InvalidLLMOutputError(err_msg)
            raise ReasoningWorkflowExecutionError(err_msg)

        scan_data = final_state.get("scan_data") or {}
        vuln_data = final_state.get("vulnerability_data") or {}

        recon_raw = final_state.get("reconnaissance_summary")
        vuln_raw = final_state.get("vulnerability_summary")
        report_raw = final_state.get("security_report")

        result = SecurityReasoningResult(
            reasoning_id=str(uuid.uuid4()),
            scan_id=canonical_id,
            target=str(scan_data.get("target") or vuln_data.get("target") or "unknown"),
            execution_status=status,
            executed_at=datetime.now(timezone.utc).isoformat(),
            model_info={
                "base_url": self.workflow.config.ollama_base_url,
                "model": self.workflow.config.ollama_model,
                "temperature": self.workflow.config.temperature,
                "timeout_seconds": self.workflow.config.timeout_seconds,
            },
            reconnaissance_summary=(
                ReconnaissanceSummary.model_validate(recon_raw) if recon_raw else None
            ),
            vulnerability_summary=(
                VulnerabilitySummary.model_validate(vuln_raw) if vuln_raw else None
            ),
            attack_path_candidates=[
                AttackPathCandidate.model_validate(item)
                for item in final_state.get("attack_path_candidates", [])
            ],
            risk_assessments=[
                RiskAssessment.model_validate(item)
                for item in final_state.get("risk_assessments", [])
            ],
            security_report=SecurityReport.model_validate(report_raw) if report_raw else None,
            validation_warnings=final_state.get("validation_warnings", []),
            errors=errors,
            execution_metadata=metadata,
            source_scan_summary={
                "scan_id": scan_data.get("scan_id"),
                "target": scan_data.get("target"),
                "completed_at": scan_data.get("completed_at"),
                "summary": scan_data.get("summary"),
            },
            source_analysis_summary={
                "analysis_id": vuln_data.get("analysis_id"),
                "analysis_status": vuln_data.get("analysis_status"),
                "analyzed_at": vuln_data.get("analyzed_at"),
                "summary": vuln_data.get("summary"),
            },
        )
        self.reasoning_storage.save_reasoning(result)
        return result

    def get_reasoning(self, scan_id: str) -> SecurityReasoningResult:
        """Retrieve a stored reasoning output."""
        return self.reasoning_storage.get_reasoning(scan_id)

    def list_reasoning(self) -> ReasoningListResponse:
        """List stored reasoning outputs."""
        items = self.reasoning_storage.list_reasoning()
        return ReasoningListResponse(total=len(items), reasoning_results=items)

    def get_attack_paths(self, scan_id: str) -> AttackPathsResponse:
        """Retrieve proposed attack-path candidates for a scan."""
        record = self.get_reasoning(scan_id)
        return AttackPathsResponse(
            scan_id=record.scan_id,
            execution_status=record.execution_status,
            total_attack_paths=len(record.attack_path_candidates),
            attack_path_candidates=record.attack_path_candidates,
            validation_warnings=record.validation_warnings,
        )

    def get_report(self, scan_id: str) -> ReportResponse:
        """Retrieve the generated security report for a scan."""
        record = self.get_reasoning(scan_id)
        if record.security_report is None:
            raise ReasoningNotFoundError(
                f"Security report was not generated for scan '{record.scan_id}' "
                f"(execution_status={record.execution_status})."
            )
        return ReportResponse(
            scan_id=record.scan_id,
            execution_status=record.execution_status,
            executed_at=record.executed_at,
            security_report=record.security_report,
        )
