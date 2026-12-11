"""Application configuration loaded and validated via pydantic-settings."""

import ipaddress
from functools import lru_cache
from pathlib import Path

from pydantic import Field, SecretStr, field_validator
from pydantic_settings import BaseSettings, SettingsConfigDict

BACKEND_DIR = Path(__file__).resolve().parent.parent
PROJECT_ROOT = BACKEND_DIR.parent
ENV_FILE_PATH = BACKEND_DIR / ".env"

IPNetwork = ipaddress.IPv4Network | ipaddress.IPv6Network


class Settings(BaseSettings):
    """Centralized application settings validated at startup."""

    model_config = SettingsConfigDict(
        env_file=str(ENV_FILE_PATH),
        env_file_encoding="utf-8",
        case_sensitive=True,
        extra="ignore",
    )

    PROJECT_NAME: str = Field(default="LLM Penetration Testing Platform", min_length=1)
    APP_VERSION: str = Field(default="1.0.0", min_length=1)
    DEBUG: bool = Field(default=False)
    LOG_LEVEL: str = Field(default="INFO", min_length=1)

    CORS_ORIGINS: list[str] = Field(default_factory=lambda: ["http://localhost:5173"])

    NEO4J_URI: str = Field(..., min_length=1)
    NEO4J_USERNAME: str = Field(..., min_length=1)
    NEO4J_PASSWORD: SecretStr = Field(...)

    OLLAMA_BASE_URL: str = Field(..., min_length=1)
    OLLAMA_MODEL: str = Field(..., min_length=1)
    OLLAMA_TEMPERATURE: float = Field(default=0.1, ge=0.0, le=2.0)
    OLLAMA_TIMEOUT: int = Field(default=60, ge=5, le=600)
    REASONING_DIR: Path = Field(default_factory=lambda: PROJECT_ROOT / "datasets" / "reasoning")
    REASONING_JOBS_DIR: Path = Field(
        default_factory=lambda: PROJECT_ROOT / "datasets" / "reasoning_jobs"
    )
    REASONING_MAX_CONCURRENT_JOBS: int = Field(default=2, ge=1, le=16)

    NMAP_BINARY: str = Field(default="nmap", min_length=1)
    NMAP_TIMEOUT: int = Field(default=180, ge=1, le=3600)
    MAX_SCAN_HOSTS: int = Field(default=256, ge=1, le=256)
    MAX_XML_SIZE_MB: int = Field(default=10, ge=1, le=100)
    SCAN_ALLOWED_CIDRS: str = Field(default="127.0.0.1/32,::1/128", min_length=1)
    SCANS_DIR: Path = Field(default_factory=lambda: PROJECT_ROOT / "datasets" / "scans")

    NVD_API_BASE_URL: str = Field(
        default="https://services.nvd.nist.gov/rest/json/cves/2.0",
        min_length=1,
    )
    NVD_API_KEY: SecretStr | None = Field(default=None)
    NVD_REQUEST_INTERVAL_SECONDS: float = Field(default=6.0, ge=0.0, le=120.0)
    KEV_FEED_URL: str = Field(
        default="https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json",
        min_length=1,
    )
    EPSS_API_URL: str = Field(default="https://api.first.org/data/v1/epss", min_length=1)
    VULNERABILITY_CACHE_TTL_HOURS: int = Field(default=24, ge=1, le=720)
    VULNERABILITY_REQUEST_TIMEOUT: int = Field(default=20, ge=1, le=120)
    MAX_CVES_PER_SERVICE: int = Field(default=100, ge=1, le=2000)
    ANALYSES_DIR: Path = Field(default_factory=lambda: PROJECT_ROOT / "datasets" / "analyses")
    VULNERABILITY_CACHE_DIR: Path = Field(
        default_factory=lambda: PROJECT_ROOT / "datasets" / "cache" / "vulnerability"
    )
    GRAPHS_DIR: Path = Field(default_factory=lambda: PROJECT_ROOT / "datasets" / "graphs")
    GRAPH_MAX_PATH_LENGTH: int = Field(default=8, ge=1, le=50)
    GRAPH_MAX_PATHS: int = Field(default=50, ge=1, le=500)

    @field_validator("NEO4J_URI")
    @classmethod
    def validate_neo4j_uri(cls, value: str) -> str:
        cleaned = value.strip()
        allowed_schemes = ("bolt://", "bolt+s://", "bolt+ssc://", "neo4j://", "neo4j+s://", "neo4j+ssc://")
        if not cleaned.startswith(allowed_schemes):
            raise ValueError("NEO4J_URI must use a valid Neo4j Bolt or Neo4j scheme (e.g., bolt://localhost:7687).")
        return cleaned

    @field_validator("NEO4J_USERNAME", "OLLAMA_MODEL", "PROJECT_NAME", "NMAP_BINARY")
    @classmethod
    def validate_non_empty(cls, value: str) -> str:
        cleaned = value.strip()
        if not cleaned:
            raise ValueError("Configuration value must not be empty.")
        return cleaned

    @field_validator("NEO4J_PASSWORD")
    @classmethod
    def validate_neo4j_password(cls, value: SecretStr) -> SecretStr:
        if not value.get_secret_value().strip():
            raise ValueError("NEO4J_PASSWORD must not be empty.")
        return value

    @field_validator("NVD_API_KEY", mode="before")
    @classmethod
    def normalize_optional_api_key(cls, value: str | SecretStr | None) -> str | SecretStr | None:
        if value is None:
            return None
        if isinstance(value, SecretStr):
            return value if value.get_secret_value().strip() else None
        cleaned = str(value).strip()
        return cleaned if cleaned else None

    @field_validator("OLLAMA_BASE_URL", "NVD_API_BASE_URL", "KEV_FEED_URL", "EPSS_API_URL")
    @classmethod
    def validate_http_url(cls, value: str) -> str:
        cleaned = value.strip().rstrip("/")
        if not cleaned.startswith(("http://", "https://")):
            raise ValueError("URL configuration must start with http:// or https://.")
        return cleaned

    @field_validator("SCAN_ALLOWED_CIDRS")
    @classmethod
    def validate_allowed_cidrs(cls, value: str) -> str:
        entries = [item.strip() for item in value.split(",") if item.strip()]
        if not entries:
            raise ValueError("SCAN_ALLOWED_CIDRS must contain at least one valid CIDR.")
        normalized: list[str] = []
        for entry in entries:
            try:
                net = ipaddress.ip_network(entry, strict=False)
            except ValueError as exc:
                raise ValueError(f"Invalid CIDR in SCAN_ALLOWED_CIDRS: {entry}") from exc
            normalized.append(str(net))
        return ",".join(normalized)

    def get_allowed_networks(self) -> list[IPNetwork]:
        """Parse configured allowlist CIDRs into ipaddress network objects."""
        return [
            ipaddress.ip_network(entry.strip(), strict=False)
            for entry in self.SCAN_ALLOWED_CIDRS.split(",")
            if entry.strip()
        ]


@lru_cache
def get_settings() -> Settings:
    """Return a cached Settings instance."""
    return Settings()
