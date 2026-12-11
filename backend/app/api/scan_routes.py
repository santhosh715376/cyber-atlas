"""FastAPI routes for network reconnaissance scans and scan result retrieval."""

import logging

from fastapi import APIRouter, Depends, HTTPException, status

from app.config import Settings, get_settings
from app.models.scan import ScanListResponse, ScanRequest, ScanResult
from app.scanner.nmap_parser import NmapXMLParseError
from app.scanner.nmap_scanner import NmapExecutionError, NmapNotFoundError, NmapTimeoutError
from app.scanner.target_validator import TargetValidationError
from app.services.scan_service import ScanService
from app.services.scan_storage import InvalidScanIdError, ScanNotFoundError, ScanStorageError

logger = logging.getLogger(__name__)

router = APIRouter(prefix="/api/scans", tags=["Scans"])


def get_scan_service(settings: Settings = Depends(get_settings)) -> ScanService:
    """Dependency provider returning a configured ScanService instance."""
    return ScanService.from_settings(settings)


@router.post(
    "",
    response_model=ScanResult,
    status_code=status.HTTP_201_CREATED,
    summary="Execute a network reconnaissance scan",
    description=(
        "Validates the target IP/CIDR against the configured allowlist, executes Nmap "
        "with a conservative discovery profile, parses Nmap XML safely, normalizes "
        "host and service data, and persists the result to datasets/scans/."
    ),
    responses={
        400: {"description": "Invalid or unauthorized target"},
        502: {"description": "Scanner execution or XML parsing failure"},
        503: {"description": "Nmap binary is not installed or unavailable"},
        504: {"description": "Nmap scan timed out"},
    },
)
async def create_scan(
    request: ScanRequest,
    service: ScanService = Depends(get_scan_service),
) -> ScanResult:
    """Validate target, execute Nmap scan, normalize XML output, and store JSON."""
    try:
        return await service.execute_scan(request.target)
    except TargetValidationError as exc:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)) from exc
    except NmapNotFoundError as exc:
        logger.warning("Scan rejected because Nmap binary is unavailable.")
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail=str(exc),
        ) from exc
    except NmapTimeoutError as exc:
        logger.warning("Scan timed out for target.")
        raise HTTPException(
            status_code=status.HTTP_504_GATEWAY_TIMEOUT,
            detail=str(exc),
        ) from exc
    except NmapExecutionError as exc:
        logger.error("Nmap execution failed: %s", type(exc).__name__)
        raise HTTPException(
            status_code=status.HTTP_502_BAD_GATEWAY,
            detail="Nmap scan execution failed.",
        ) from exc
    except NmapXMLParseError as exc:
        logger.error("Nmap XML parsing failed: %s", type(exc).__name__)
        raise HTTPException(
            status_code=status.HTTP_502_BAD_GATEWAY,
            detail=f"Failed to parse Nmap XML output: {exc}",
        ) from exc
    except ScanStorageError as exc:
        logger.error("Failed to store scan result: %s", type(exc).__name__)
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail="Failed to persist scan result.",
        ) from exc


@router.get(
    "",
    response_model=ScanListResponse,
    summary="List completed reconnaissance scans",
    description="Returns summary metadata for all previously persisted reconnaissance scans.",
)
async def list_scans(
    service: ScanService = Depends(get_scan_service),
) -> ScanListResponse:
    """List previously completed scans."""
    scans = service.list_scans()
    return ScanListResponse(total=len(scans), scans=scans)


@router.get(
    "/{scan_id}",
    response_model=ScanResult,
    summary="Retrieve a completed scan result",
    description="Returns the full normalized JSON result for a persisted scan UUID.",
    responses={
        400: {"description": "Invalid scan ID format"},
        404: {"description": "Scan ID not found"},
    },
)
async def get_scan(
    scan_id: str,
    service: ScanService = Depends(get_scan_service),
) -> ScanResult:
    """Retrieve a stored scan result by its UUID."""
    try:
        return service.get_scan(scan_id)
    except InvalidScanIdError as exc:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)) from exc
    except ScanNotFoundError as exc:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=str(exc)) from exc
    except ScanStorageError as exc:
        logger.error("Failed to load scan result: %s", type(exc).__name__)
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail="Failed to retrieve stored scan result.",
        ) from exc
