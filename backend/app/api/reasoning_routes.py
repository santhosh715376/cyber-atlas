"""FastAPI routes for Phase 4 multi-agent security reasoning and reporting."""

import logging

from fastapi import APIRouter, Depends, HTTPException, Query, Request, status

from app.agents.base_agent import (
    InvalidLLMOutputError,
    OllamaModelMissingError,
    OllamaUnavailableError,
)
from app.config import Settings, get_settings
from app.models.reasoning import (
    AttackPathsResponse,
    ReasoningJobListResponse,
    ReasoningJobRecord,
    ReasoningJobSubmitResponse,
    ReasoningListResponse,
    ReportResponse,
    SecurityReasoningResult,
)
from app.services.reasoning_jobs import (
    DuplicateReasoningJobError,
    ReasoningJobFailedError,
    ReasoningJobManager,
    ReasoningJobNotFinishedError,
    ReasoningJobNotFoundError,
    ReasoningJobStorageError,
)
from app.services.reasoning_service import (
    ReasoningNotFoundError,
    ReasoningStorageError,
    ReasoningWorkflowExecutionError,
    SecurityReasoningService,
)
from app.services.scan_storage import InvalidScanIdError, ScanNotFoundError
from app.vulnerability.exceptions import AnalysisNotFoundError

logger = logging.getLogger(__name__)

router = APIRouter(prefix="/api/reasoning", tags=["Security Reasoning"])


def get_reasoning_service(
    settings: Settings = Depends(get_settings),
) -> SecurityReasoningService:
    """Dependency provider returning a configured SecurityReasoningService."""
    return SecurityReasoningService.from_settings(settings)


def get_reasoning_job_manager(
    request: Request,
    settings: Settings = Depends(get_settings),
) -> ReasoningJobManager:
    """Dependency provider yielding the singleton ReasoningJobManager."""
    manager = getattr(request.app.state, "reasoning_job_manager", None)
    if manager is None:
        manager = ReasoningJobManager.from_settings(settings)
        request.app.state.reasoning_job_manager = manager
    return manager


@router.post(
    "/{scan_id}/jobs",
    response_model=ReasoningJobSubmitResponse,
    status_code=status.HTTP_202_ACCEPTED,
    summary="Submit asynchronous LangGraph security reasoning job",
    description=(
        "Validates Phase 2/3 artifacts, prevents duplicate concurrent jobs for the same scan, "
        "queues a persistent background reasoning worker, and returns HTTP 202 with job URLs."
    ),
    responses={
        400: {"description": "Invalid scan ID format"},
        404: {"description": "Missing Phase 2 scan or Phase 3 vulnerability analysis"},
        409: {"description": "An active reasoning job is already queued or running for this scan"},
    },
)
async def submit_reasoning_job(
    scan_id: str,
    manager: ReasoningJobManager = Depends(get_reasoning_job_manager),
) -> ReasoningJobSubmitResponse:
    """Submit a non-blocking background LangGraph security reasoning job."""
    try:
        return await manager.submit_job(scan_id)
    except InvalidScanIdError as exc:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)) from exc
    except (ScanNotFoundError, AnalysisNotFoundError) as exc:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=str(exc)) from exc
    except DuplicateReasoningJobError as exc:
        raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail=str(exc)) from exc
    except ReasoningJobStorageError as exc:
        logger.error("Failed to enqueue reasoning job: %s", type(exc).__name__)
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail="Failed to enqueue background reasoning job.",
        ) from exc


@router.get(
    "/jobs",
    response_model=ReasoningJobListResponse,
    summary="List background reasoning jobs",
    description="Lists persisted reasoning jobs newest-first, optionally filtered by scan_id.",
    responses={400: {"description": "Invalid scan_id query filter"}},
)
async def list_reasoning_jobs(
    scan_id: str | None = Query(default=None),
    manager: ReasoningJobManager = Depends(get_reasoning_job_manager),
) -> ReasoningJobListResponse:
    """List background reasoning jobs."""
    try:
        return manager.list_jobs(scan_id=scan_id)
    except InvalidScanIdError as exc:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)) from exc


@router.get(
    "/jobs/{job_id}",
    response_model=ReasoningJobRecord,
    summary="Get background reasoning job status",
    description="Returns current lifecycle status, stage progress, and timestamps for job_id.",
    responses={
        400: {"description": "Invalid job ID format"},
        404: {"description": "Job not found"},
    },
)
async def get_reasoning_job_status(
    job_id: str,
    manager: ReasoningJobManager = Depends(get_reasoning_job_manager),
) -> ReasoningJobRecord:
    """Retrieve background reasoning job status by UUID."""
    try:
        return manager.get_job(job_id)
    except InvalidScanIdError as exc:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)) from exc
    except ReasoningJobNotFoundError as exc:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=str(exc)) from exc
    except ReasoningJobStorageError as exc:
        logger.error("Failed to read reasoning job: %s", type(exc).__name__)
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail="Failed to read reasoning job status.",
        ) from exc


@router.get(
    "/jobs/{job_id}/result",
    response_model=SecurityReasoningResult,
    summary="Get completed reasoning result for job",
    description="Returns the SecurityReasoningResult produced by a completed or partial background job.",
    responses={
        400: {"description": "Invalid job ID format"},
        404: {"description": "Job not found"},
        409: {"description": "Job is still queued/running or terminated without result"},
    },
)
async def get_reasoning_job_result(
    job_id: str,
    manager: ReasoningJobManager = Depends(get_reasoning_job_manager),
) -> SecurityReasoningResult:
    """Retrieve final reasoning output for a finished job."""
    try:
        return manager.get_job_result(job_id)
    except InvalidScanIdError as exc:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)) from exc
    except ReasoningJobNotFoundError as exc:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=str(exc)) from exc
    except (ReasoningJobNotFinishedError, ReasoningJobFailedError) as exc:
        raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail=str(exc)) from exc
    except ReasoningJobStorageError as exc:
        logger.error("Failed to retrieve reasoning job result: %s", type(exc).__name__)
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail="Failed to retrieve reasoning job result.",
        ) from exc


@router.post(
    "/{scan_id}",
    response_model=SecurityReasoningResult,
    status_code=status.HTTP_201_CREATED,
    summary="Execute LangGraph multi-agent security reasoning",
    description=(
        "Executes the Phase 4 LangGraph StateGraph workflow over existing Phase 2 scan and "
        "Phase 3 vulnerability analysis JSONs, validates structured LLM outputs against ground "
        "truth evidence, and persists results to datasets/reasoning/{scan_id}.json."
    ),
    responses={
        400: {"description": "Invalid scan ID format"},
        404: {"description": "Missing Phase 2 scan or Phase 3 vulnerability analysis"},
        502: {"description": "Invalid or unparseable LLM structured output"},
        503: {"description": "Ollama service unavailable or configured model missing"},
        500: {"description": "Workflow or storage failure"},
    },
)
async def execute_reasoning(
    scan_id: str,
    service: SecurityReasoningService = Depends(get_reasoning_service),
) -> SecurityReasoningResult:
    """Run multi-agent security reasoning on an existing scan and Phase 3 analysis."""
    try:
        return await service.execute_reasoning(scan_id)
    except InvalidScanIdError as exc:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)) from exc
    except (ScanNotFoundError, AnalysisNotFoundError) as exc:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=str(exc)) from exc
    except (OllamaUnavailableError, OllamaModelMissingError) as exc:
        logger.warning("Reasoning blocked due to Ollama unavailability: %s", type(exc).__name__)
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail=str(exc),
        ) from exc
    except InvalidLLMOutputError as exc:
        logger.warning("Reasoning failed due to invalid LLM structured output.")
        raise HTTPException(
            status_code=status.HTTP_502_BAD_GATEWAY,
            detail=str(exc),
        ) from exc
    except (ReasoningWorkflowExecutionError, ReasoningStorageError) as exc:
        logger.error("Reasoning execution/storage error: %s", type(exc).__name__)
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail="Security reasoning execution failed.",
        ) from exc


@router.get(
    "",
    response_model=ReasoningListResponse,
    summary="List available security reasoning outputs",
    description="Returns summary metadata for all persisted Phase 4 reasoning results.",
)
async def list_reasoning(
    service: SecurityReasoningService = Depends(get_reasoning_service),
) -> ReasoningListResponse:
    """List available completed or partial reasoning records."""
    return service.list_reasoning()


@router.get(
    "/{scan_id}",
    response_model=SecurityReasoningResult,
    summary="Retrieve complete security reasoning output",
    description="Returns the complete persisted LangGraph reasoning JSON for a scan UUID.",
    responses={
        400: {"description": "Invalid scan ID format"},
        404: {"description": "Reasoning output not found"},
    },
)
async def get_reasoning(
    scan_id: str,
    service: SecurityReasoningService = Depends(get_reasoning_service),
) -> SecurityReasoningResult:
    """Retrieve complete reasoning output by scan ID."""
    try:
        return service.get_reasoning(scan_id)
    except InvalidScanIdError as exc:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)) from exc
    except ReasoningNotFoundError as exc:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=str(exc)) from exc
    except ReasoningStorageError as exc:
        logger.error("Failed to read reasoning record: %s", type(exc).__name__)
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail="Failed to retrieve reasoning record.",
        ) from exc


@router.get(
    "/{scan_id}/attack-paths",
    response_model=AttackPathsResponse,
    summary="Retrieve proposed attack-path candidates",
    description="Returns validated attack-path hypotheses and grounding warnings for a scan UUID.",
    responses={
        400: {"description": "Invalid scan ID format"},
        404: {"description": "Reasoning output not found"},
    },
)
async def get_attack_paths(
    scan_id: str,
    service: SecurityReasoningService = Depends(get_reasoning_service),
) -> AttackPathsResponse:
    """Retrieve proposed attack-path candidates for a scan."""
    try:
        return service.get_attack_paths(scan_id)
    except InvalidScanIdError as exc:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)) from exc
    except ReasoningNotFoundError as exc:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=str(exc)) from exc
    except ReasoningStorageError as exc:
        logger.error("Failed to read attack paths: %s", type(exc).__name__)
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail="Failed to retrieve attack paths.",
        ) from exc


@router.get(
    "/{scan_id}/report",
    response_model=ReportResponse,
    summary="Retrieve generated security assessment report",
    description="Returns the executive and technical SecurityReport generated for a scan UUID.",
    responses={
        400: {"description": "Invalid scan ID format"},
        404: {"description": "Reasoning output or report not found"},
    },
)
async def get_report(
    scan_id: str,
    service: SecurityReasoningService = Depends(get_reasoning_service),
) -> ReportResponse:
    """Retrieve the generated SecurityReport for a scan."""
    try:
        return service.get_report(scan_id)
    except InvalidScanIdError as exc:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)) from exc
    except ReasoningNotFoundError as exc:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=str(exc)) from exc
    except ReasoningStorageError as exc:
        logger.error("Failed to read security report: %s", type(exc).__name__)
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail="Failed to retrieve security report.",
        ) from exc
