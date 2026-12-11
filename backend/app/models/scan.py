"""Pydantic models for network reconnaissance scans, hosts, services, and API contracts."""

from pydantic import BaseModel, Field


class AddressRecord(BaseModel):
    """Network or link-layer address discovered for a host."""

    address: str
    type: str


class PortServiceInfo(BaseModel):
    """Normalized port state and service identification evidence."""

    port: int = Field(..., ge=1, le=65535)
    protocol: str
    state: str
    service: str | None = None
    product: str | None = None
    version: str | None = None
    extrainfo: str | None = None
    method: str | None = None
    confidence: int | None = None
    reason: str | None = None


class NormalizedHost(BaseModel):
    """Normalized host record with discovered addresses, status, and ports."""

    ip_address: str
    addresses: list[AddressRecord] = Field(default_factory=list)
    hostname: str | None = None
    hostnames: list[str] = Field(default_factory=list)
    status: str
    reason: str | None = None
    open_ports: list[PortServiceInfo] = Field(default_factory=list)
    ports: list[PortServiceInfo] = Field(default_factory=list)


class ScanSummary(BaseModel):
    """Aggregated counts for a completed reconnaissance scan."""

    total_hosts: int = Field(..., ge=0)
    hosts_up: int = Field(..., ge=0)
    total_open_ports: int = Field(..., ge=0)
    total_ports: int = Field(default=0, ge=0)


class ScanMetadata(BaseModel):
    """Scanner execution metadata extracted from Nmap XML."""

    nmap_version: str | None = None
    args: str | None = None
    start_time: str | None = None
    completion_time: str | None = None
    elapsed_seconds: float | None = None
    summary_text: str | None = None


class ScanResult(BaseModel):
    """Canonical JSON structure persisted and returned for a completed scan."""

    scan_id: str
    target: str
    scanner: str = "Nmap"
    scan_status: str = "completed"
    started_at: str
    completed_at: str
    metadata: ScanMetadata = Field(default_factory=ScanMetadata)
    hosts: list[NormalizedHost] = Field(default_factory=list)
    summary: ScanSummary


class ScanRequest(BaseModel):
    """API request payload to trigger a reconnaissance scan."""

    target: str = Field(
        ...,
        min_length=1,
        max_length=128,
        description="Authorized IPv4/IPv6 address or CIDR range (e.g. 127.0.0.1).",
        examples=["127.0.0.1"],
    )


class ScanListItem(BaseModel):
    """Summary entry returned when listing completed scans."""

    scan_id: str
    target: str
    scan_status: str
    started_at: str
    completed_at: str
    host_count: int
    open_port_count: int


class ScanListResponse(BaseModel):
    """Response payload for listing previously completed scans."""

    total: int
    scans: list[ScanListItem]
