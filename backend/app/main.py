"""FastAPI application entry point."""

from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
import logging

from fastapi import FastAPI, HTTPException, Request
from fastapi.exceptions import RequestValidationError
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse

from app.api.graph_routes import router as graph_router
from app.api.health import router as health_router
from app.api.reasoning_routes import router as reasoning_router
from app.api.scan_routes import router as scan_router
from app.api.vulnerability_routes import router as vulnerability_router
from app.config import get_settings
from app.services.reasoning_jobs import ReasoningJobManager

logger = logging.getLogger(__name__)


def _configure_logging(level_name: str) -> None:
    numeric_level = getattr(logging, level_name.upper(), logging.INFO)
    logging.basicConfig(
        level=numeric_level,
        format="%(asctime)s | %(levelname)s | %(name)s | %(message)s",
    )


@asynccontextmanager
async def _lifespan(application: FastAPI) -> AsyncIterator[None]:
    settings = get_settings()
    manager = ReasoningJobManager.from_settings(settings)
    application.state.reasoning_job_manager = manager
    try:
        yield
    finally:
        await manager.shutdown()


def create_application() -> FastAPI:
    """Construct and configure the FastAPI application instance."""
    settings = get_settings()
    _configure_logging(settings.LOG_LEVEL)

    application = FastAPI(
        title=settings.PROJECT_NAME,
        version=settings.APP_VERSION,
        description="LLM-Orchestrated Automated Penetration Testing & Attack-Path Graph Visualizer Backend",
        debug=settings.DEBUG,
        lifespan=_lifespan,
    )

    application.add_middleware(
        CORSMiddleware,
        allow_origins=settings.CORS_ORIGINS,
        allow_credentials=True,
        allow_methods=["GET", "POST", "OPTIONS"],
        allow_headers=["*"],
    )

    @application.exception_handler(HTTPException)
    async def http_exception_handler(_request: Request, exc: HTTPException) -> JSONResponse:
        return JSONResponse(
            status_code=exc.status_code,
            content={"error": "http_error", "detail": exc.detail},
        )

    @application.exception_handler(RequestValidationError)
    async def validation_exception_handler(_request: Request, exc: RequestValidationError) -> JSONResponse:
        return JSONResponse(
            status_code=422,
            content={"error": "validation_error", "detail": exc.errors()},
        )

    @application.exception_handler(Exception)
    async def unhandled_exception_handler(_request: Request, exc: Exception) -> JSONResponse:
        logger.exception("Unhandled application error: %s", type(exc).__name__)
        return JSONResponse(
            status_code=500,
            content={
                "error": "internal_server_error",
                "detail": "An unexpected internal error occurred.",
            },
        )

    application.include_router(health_router)
    application.include_router(scan_router)
    application.include_router(vulnerability_router)
    application.include_router(reasoning_router)
    application.include_router(graph_router)
    return application


app = create_application()
