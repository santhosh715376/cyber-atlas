"""API routes for service metadata, liveness, and dependency readiness."""

from fastapi import APIRouter, Depends

from app.config import Settings, get_settings
from app.models.health import HealthResponse, ReadinessResponse, RootResponse
from app.services.health import check_neo4j_health, check_ollama_health

router = APIRouter()


@router.get("/", response_model=RootResponse, tags=["System"])
async def read_root(settings: Settings = Depends(get_settings)) -> RootResponse:
    """Return project metadata and basic service status."""
    return RootResponse(
        project=settings.PROJECT_NAME,
        status="running",
        version=settings.APP_VERSION,
    )


@router.get("/health", response_model=HealthResponse, tags=["Health"])
async def health_check() -> HealthResponse:
    """Liveness check for the FastAPI backend process only."""
    return HealthResponse(status="healthy", backend="operational")


@router.get("/health/ready", response_model=ReadinessResponse, tags=["Health"])
async def readiness_check(settings: Settings = Depends(get_settings)) -> ReadinessResponse:
    """Informative readiness check probing real Neo4j and Ollama connectivity."""
    neo4j_status = await check_neo4j_health(settings)
    ollama_status = await check_ollama_health(settings)

    is_ready = neo4j_status.status == "healthy" and ollama_status.status == "healthy"
    return ReadinessResponse(
        status="ready" if is_ready else "degraded",
        ready=is_ready,
        backend="operational",
        dependencies={
            "neo4j": neo4j_status,
            "ollama": ollama_status,
        },
    )
