"""Normalization of parsed Nmap data into canonical ScanResult schemas."""

import uuid
from datetime import datetime, timezone

from app.models.scan import ScanResult, ScanSummary
from app.scanner.nmap_parser import ParsedNmapScan


def _to_utc_iso(dt: datetime | None) -> str:
    if dt is None:
        return datetime.now(timezone.utc).isoformat()
    if dt.tzinfo is None:
        return dt.replace(tzinfo=timezone.utc).isoformat()
    return dt.astimezone(timezone.utc).isoformat()


class DataNormalizer:
    """Converts ParsedNmapScan structures into validated ScanResult payloads."""

    def normalize(
        self,
        parsed_scan: ParsedNmapScan,
        target: str,
        scan_id: str | None = None,
        scan_status: str = "completed",
        started_at: datetime | None = None,
        completed_at: datetime | None = None,
    ) -> ScanResult:
        """Build a validated ScanResult with UTC timestamps and accurate summaries."""
        resolved_scan_id = scan_id or str(uuid.uuid4())
        started_iso = _to_utc_iso(started_at)
        completed_iso = _to_utc_iso(completed_at)

        hosts = parsed_scan.hosts
        total_hosts = len(hosts)
        hosts_up = sum(1 for host in hosts if host.status == "up")
        total_open_ports = sum(len(host.open_ports) for host in hosts)
        total_ports = sum(len(host.ports) for host in hosts)

        summary = ScanSummary(
            total_hosts=total_hosts,
            hosts_up=hosts_up,
            total_open_ports=total_open_ports,
            total_ports=total_ports,
        )

        return ScanResult(
            scan_id=resolved_scan_id,
            target=target,
            scanner=parsed_scan.scanner,
            scan_status=scan_status,
            started_at=started_iso,
            completed_at=completed_iso,
            metadata=parsed_scan.metadata,
            hosts=hosts,
            summary=summary,
        )
