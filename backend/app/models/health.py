"""Pydantic response schemas for root, health, and readiness endpoints."""

from pydantic import BaseModel


class RootResponse(BaseModel):
    """Root API metadata response."""

    project: str
    status: str
    version: str


class HealthResponse(BaseModel):
    """Liveness response for the FastAPI backend process."""

    status: str
    backend: str


class DependencyStatus(BaseModel):
    """Connectivity status for an individual external service."""

    status: str
    detail: str


class OllamaDependencyStatus(DependencyStatus):
    """Connectivity and configured model status for Ollama."""

    model: str
    model_available: bool


class ReadinessResponse(BaseModel):
    """Readiness response reflecting real dependency connectivity."""

    status: str
    ready: bool
    backend: str
    dependencies: dict[str, DependencyStatus | OllamaDependencyStatus]
