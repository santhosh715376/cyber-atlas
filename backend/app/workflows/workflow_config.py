"""Configuration model for the Phase 4 LangGraph security reasoning workflow."""

from pydantic import BaseModel, Field

from app.config import Settings


class WorkflowConfig(BaseModel):
    """Runtime settings governing LLM model parameters and workflow behavior."""

    ollama_base_url: str = Field(..., min_length=1)
    ollama_model: str = Field(..., min_length=1)
    temperature: float = Field(default=0.1, ge=0.0, le=2.0)
    timeout_seconds: int = Field(default=60, ge=5, le=600)

    @classmethod
    def from_settings(cls, settings: Settings) -> "WorkflowConfig":
        """Build WorkflowConfig from application Settings."""
        return cls(
            ollama_base_url=settings.OLLAMA_BASE_URL,
            ollama_model=settings.OLLAMA_MODEL,
            temperature=settings.OLLAMA_TEMPERATURE,
            timeout_seconds=settings.OLLAMA_TIMEOUT,
        )
