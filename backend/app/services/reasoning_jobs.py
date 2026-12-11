"""Persistent asynchronous background job management for Phase 4 security reasoning."""

import asyncio
from datetime import datetime, timezone
import json
import logging
from pathlib import Path
from typing import Any
import uuid

from pydantic import ValidationError

from app.agents.base_agent import (
    InvalidLLMOutputError,
    OllamaModelMissingError,
    OllamaUnavailableError,
)
from app.config import Settings
from app.models.reasoning import (
    JobStatus,
    ReasoningJobListResponse,
    ReasoningJobRecord,
    ReasoningJobSubmitResponse,
    SecurityReasoningResult,
)
from app.services.reasoning_service import (
    ReasoningNotFoundError,
    ReasoningStorageError,
    ReasoningWorkflowExecutionError,
    SecurityReasoningService,
)
from app.services.scan_storage import InvalidScanIdError, ScanNotFoundError, ScanStorage
from app.vulnerability.exceptions import AnalysisNotFoundError
from app.vulnerability.cache_manager import atomic_write_text

logger = logging.getLogger(__name__)

_DEFAULT_STAGE_STATUSES: dict[str, str] = {
    "load_security_context": "pending",
    "reconnaissance_analysis": "pending",
    "vulnerability_analysis": "pending",
    "attack_path_reasoning": "pending",
    "risk_assessment": "pending",
    "report_generation": "pending",
    "finalize_execution": "pending",
}


class ReasoningJobStorageError(Exception):
    """Base exception for reasoning job persistence failures."""


class ReasoningJobNotFoundError(Exception):
    """Raised when a requested job ID cannot be found."""


class DuplicateReasoningJobError(Exception):
    """Raised when an active queued/running job already exists for scan_id."""

    def __init__(self, scan_id: str, existing_job_id: str) -> None:
        self.scan_id = scan_id
        self.existing_job_id = existing_job_id
        super().__init__(
            f"An active reasoning job ('{existing_job_id}') is already queued or running for scan '{scan_id}'."
        )


class ReasoningJobNotFinishedError(Exception):
    """Raised when retrieving results for a queued or running job."""

    def __init__(self, job_id: str, status: JobStatus) -> None:
        self.job_id = job_id
        self.status = status
        super().__init__(f"Reasoning job '{job_id}' is currently '{status.value}'.")


class ReasoningJobFailedError(Exception):
    """Raised when retrieving results for a failed or interrupted job with no output."""

    def __init__(self, job_id: str, status: JobStatus, reason: str | None) -> None:
        self.job_id = job_id
        self.status = status
        super().__init__(
            f"Reasoning job '{job_id}' ended with status '{status.value}': {reason or 'No reasoning output generated.'}"
        )


class ReasoningJobStorage:
    """Atomically stores and loads persistent ReasoningJobRecord JSON files."""

    def __init__(self, jobs_dir: Path) -> None:
        self.jobs_dir = Path(jobs_dir)

    def _ensure_dir(self) -> Path:
        self.jobs_dir.mkdir(parents=True, exist_ok=True)
        return self.jobs_dir.resolve()

    def _resolve_path(self, job_id: str) -> Path:
        canonical_id = ScanStorage.validate_scan_id(job_id)
        base_dir = self._ensure_dir()
        target_path = (base_dir / f"{canonical_id}.json").resolve()
        if target_path.parent != base_dir:
            raise InvalidScanIdError("Resolved job path escapes configured directory.")
        return target_path

    def save_job(self, record: ReasoningJobRecord) -> Path:
        """Persist a job record atomically under datasets/reasoning_jobs/{job_id}.json."""
        target_path = self._resolve_path(record.job_id)
        try:
            return atomic_write_text(target_path, record.model_dump_json(indent=2))
        except OSError as exc:
            raise ReasoningJobStorageError(
                f"Failed to save reasoning job '{record.job_id}': {exc}"
            ) from exc

    def get_job(self, job_id: str) -> ReasoningJobRecord:
        """Load and validate a persisted ReasoningJobRecord by UUID."""
        target_path = self._resolve_path(job_id)
        if not target_path.is_file():
            raise ReasoningJobNotFoundError(f"Reasoning job '{job_id}' was not found.")
        try:
            return ReasoningJobRecord.model_validate_json(target_path.read_text(encoding="utf-8"))
        except (OSError, ValidationError, ValueError) as exc:
            raise ReasoningJobStorageError(
                f"Failed to read reasoning job '{job_id}': {exc}"
            ) from exc

    def list_jobs(self, scan_id: str | None = None) -> list[ReasoningJobRecord]:
        """List persisted jobs newest-first, optionally filtered by canonical scan_id."""
        canonical_scan = ScanStorage.validate_scan_id(scan_id) if scan_id else None
        base_dir = self._ensure_dir()
        records: list[ReasoningJobRecord] = []
        for file_path in base_dir.glob("*.json"):
            try:
                ScanStorage.validate_scan_id(file_path.stem)
                raw = json.loads(file_path.read_text(encoding="utf-8"))
                record = ReasoningJobRecord.model_validate(raw)
                if canonical_scan and record.scan_id != canonical_scan:
                    continue
                records.append(record)
            except (Exception,):  # noqa: BLE001
                continue
        records.sort(key=lambda item: item.created_at, reverse=True)
        return records


class ReasoningJobManager:
    """Manages persistent background LangGraph reasoning jobs with concurrency limits."""

    def __init__(
        self,
        service_factory: Any,
        job_storage: ReasoningJobStorage,
        max_concurrent_jobs: int = 2,
    ) -> None:
        self._service_factory = service_factory
        self.job_storage = job_storage
        self.max_concurrent_jobs = max(1, max_concurrent_jobs)
        self._semaphore = asyncio.Semaphore(self.max_concurrent_jobs)
        self._lock = asyncio.Lock()
        self._tasks: dict[str, asyncio.Task[None]] = {}
        self.recover_interrupted_jobs()

    @classmethod
    def from_settings(cls, settings: Settings) -> "ReasoningJobManager":
        """Build a ReasoningJobManager wired from validated Settings."""
        return cls(
            service_factory=lambda: SecurityReasoningService.from_settings(settings),
            job_storage=ReasoningJobStorage(jobs_dir=settings.REASONING_JOBS_DIR),
            max_concurrent_jobs=settings.REASONING_MAX_CONCURRENT_JOBS,
        )

    def recover_interrupted_jobs(self) -> int:
        """Mark leftover queued/running jobs on disk as interrupted after restart."""
        recovered = 0
        now = datetime.now(timezone.utc).isoformat()
        for record in self.job_storage.list_jobs():
            if record.status in {JobStatus.QUEUED, JobStatus.RUNNING}:
                task = self._tasks.get(record.job_id)
                if task is not None and not task.done():
                    continue
                updated = record.model_copy(
                    update={
                        "status": JobStatus.INTERRUPTED,
                        "completed_at": now,
                        "error": "Job interrupted by application restart before completion.",
                        "error_type": "ProcessRestart",
                        "resumable": True,
                    }
                )
                self.job_storage.save_job(updated)
                recovered += 1
        if recovered:
            logger.warning("Recovered %d interrupted reasoning job(s) on startup.", recovered)
        return recovered

    async def submit_job(self, scan_id: str) -> ReasoningJobSubmitResponse:
        """Validate inputs, enforce single active job per scan, enqueue worker, return 202 metadata."""
        canonical_scan_id = ScanStorage.validate_scan_id(scan_id)
        service: SecurityReasoningService = self._service_factory()

        # Verify Phase 2 scan & Phase 3 analysis exist synchronously before queuing background work
        service.workflow.nodes.scan_storage.get_scan(canonical_scan_id)
        service.workflow.nodes.analysis_storage.get_analysis(canonical_scan_id)

        async with self._lock:
            for existing in self.job_storage.list_jobs(scan_id=canonical_scan_id):
                if existing.status in {JobStatus.QUEUED, JobStatus.RUNNING}:
                    raise DuplicateReasoningJobError(canonical_scan_id, existing.job_id)

            job_id = str(uuid.uuid4())
            created_at = datetime.now(timezone.utc).isoformat()
            record = ReasoningJobRecord(
                job_id=job_id,
                scan_id=canonical_scan_id,
                status=JobStatus.QUEUED,
                current_stage="queued",
                stage_statuses=dict(_DEFAULT_STAGE_STATUSES),
                created_at=created_at,
                model=service.workflow.config.ollama_model,
                resumable=False,
            )
            self.job_storage.save_job(record)

            task = asyncio.create_task(
                self._execute_job(job_id=job_id, scan_id=canonical_scan_id),
                name=f"reasoning-job-{job_id[:8]}",
            )
            self._tasks[job_id] = task
            task.add_done_callback(lambda _t, jid=job_id: self._tasks.pop(jid, None))

        return ReasoningJobSubmitResponse(
            job_id=job_id,
            scan_id=canonical_scan_id,
            status=JobStatus.QUEUED,
            status_url=f"/api/reasoning/jobs/{job_id}",
            result_url=f"/api/reasoning/jobs/{job_id}/result",
            message="Security reasoning job accepted and queued for background execution.",
        )

    async def _execute_job(self, job_id: str, scan_id: str) -> None:
        async with self._semaphore:
            service: SecurityReasoningService = self._service_factory()
            try:
                current = self.job_storage.get_job(job_id)
            except ReasoningJobNotFoundError:
                return

            started = current.model_copy(
                update={
                    "status": JobStatus.RUNNING,
                    "started_at": datetime.now(timezone.utc).isoformat(),
                    "current_stage": "load_security_context",
                }
            )
            self.job_storage.save_job(started)

            async def _on_stage_update(node_name: str, state: dict[str, Any]) -> None:
                try:
                    latest = self.job_storage.get_job(job_id)
                except ReasoningJobNotFoundError:
                    return
                meta = state.get("execution_metadata") or {}
                stage_updates = meta.get("stage_statuses") or {}
                merged_stages = {**latest.stage_statuses, **stage_updates}
                updated = latest.model_copy(
                    update={
                        "current_stage": node_name,
                        "stage_statuses": merged_stages,
                        "validation_warnings": list(state.get("validation_warnings") or []),
                    }
                )
                self.job_storage.save_job(updated)

            try:
                result = await service.execute_reasoning(
                    scan_id,
                    on_stage_update=_on_stage_update,
                )
                latest = self.job_storage.get_job(job_id)
                final_status = (
                    JobStatus.PARTIAL if result.execution_status == "partial" else JobStatus.COMPLETED
                )
                stage_updates = result.execution_metadata.get("stage_statuses") or {}
                completed = latest.model_copy(
                    update={
                        "status": final_status,
                        "current_stage": "finalize_execution",
                        "stage_statuses": {**latest.stage_statuses, **stage_updates},
                        "completed_at": datetime.now(timezone.utc).isoformat(),
                        "reasoning_id": result.reasoning_id,
                        "validation_warnings": result.validation_warnings,
                        "error": "; ".join(result.errors) if result.errors else None,
                    }
                )
                self.job_storage.save_job(completed)
            except asyncio.CancelledError:
                latest = self.job_storage.get_job(job_id)
                interrupted = latest.model_copy(
                    update={
                        "status": JobStatus.INTERRUPTED,
                        "completed_at": datetime.now(timezone.utc).isoformat(),
                        "error": "Job cancelled during application shutdown.",
                        "error_type": "CancelledError",
                        "resumable": True,
                    }
                )
                self.job_storage.save_job(interrupted)
                raise
            except (
                InvalidScanIdError,
                ScanNotFoundError,
                AnalysisNotFoundError,
                OllamaUnavailableError,
                OllamaModelMissingError,
                InvalidLLMOutputError,
                ReasoningWorkflowExecutionError,
                ReasoningStorageError,
                Exception,
            ) as exc:  # noqa: BLE001
                logger.warning("Reasoning job '%s' failed: %s", job_id, type(exc).__name__)
                latest = self.job_storage.get_job(job_id)
                failed = latest.model_copy(
                    update={
                        "status": JobStatus.FAILED,
                        "completed_at": datetime.now(timezone.utc).isoformat(),
                        "error": str(exc),
                        "error_type": type(exc).__name__,
                        "resumable": True,
                    }
                )
                self.job_storage.save_job(failed)

    def get_job(self, job_id: str) -> ReasoningJobRecord:
        """Return persisted job metadata by ID."""
        return self.job_storage.get_job(job_id)

    def list_jobs(self, scan_id: str | None = None) -> ReasoningJobListResponse:
        """Return all persisted reasoning jobs newest-first."""
        records = self.job_storage.list_jobs(scan_id=scan_id)
        return ReasoningJobListResponse(total=len(records), jobs=records)

    def get_job_result(self, job_id: str) -> SecurityReasoningResult:
        """Return the completed/partial SecurityReasoningResult associated with job_id."""
        record = self.job_storage.get_job(job_id)
        if record.status in {JobStatus.QUEUED, JobStatus.RUNNING}:
            raise ReasoningJobNotFinishedError(job_id, record.status)
        if record.status in {JobStatus.FAILED, JobStatus.INTERRUPTED}:
            raise ReasoningJobFailedError(job_id, record.status, record.error)
        service: SecurityReasoningService = self._service_factory()
        try:
            return service.get_reasoning(record.scan_id)
        except ReasoningNotFoundError as exc:
            raise ReasoningJobFailedError(
                job_id,
                JobStatus.FAILED,
                "Job recorded completion, but stored reasoning JSON was not found.",
            ) from exc

    async def shutdown(self) -> None:
        """Cancel active tasks cleanly on shutdown so jobs persist interrupted status."""
        active = [task for task in list(self._tasks.values()) if not task.done()]
        for task in active:
            task.cancel()
        if active:
            await asyncio.gather(*active, return_exceptions=True)
