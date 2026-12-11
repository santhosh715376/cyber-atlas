"""Unit tests for DataNormalizer JSON structure and summary accuracy."""

import uuid
from datetime import datetime, timezone

from app.scanner.data_normalizer import DataNormalizer
from app.scanner.nmap_parser import NmapXMLParser


def test_normalizes_multiple_hosts_and_counts_only_open_ports(multiple_hosts_xml: str) -> None:
    parsed = NmapXMLParser().parse(multiple_hosts_xml)
    started = datetime(2026, 12, 10, 12, 0, 0, tzinfo=timezone.utc)
    completed = datetime(2026, 12, 10, 12, 0, 8, tzinfo=timezone.utc)

    result = DataNormalizer().normalize(
        parsed_scan=parsed,
        target="192.168.56.0/29",
        started_at=started,
        completed_at=completed,
    )

    uuid.UUID(result.scan_id)  # valid UUID
    assert result.target == "192.168.56.0/29"
    assert result.scanner == "Nmap"
    assert result.scan_status == "completed"
    assert result.started_at.endswith("+00:00")
    assert result.completed_at.endswith("+00:00")
    assert result.summary.total_hosts == 3
    assert result.summary.hosts_up == 2
    assert result.summary.total_open_ports == 2  # open|filtered (53/udp) and closed (25/tcp) excluded
    assert result.summary.total_ports == 4


def test_normalizes_empty_scan(empty_scan_xml: str) -> None:
    parsed = NmapXMLParser().parse(empty_scan_xml)
    result = DataNormalizer().normalize(parsed_scan=parsed, target="192.168.56.240/29")

    assert result.hosts == []
    assert result.summary.total_hosts == 0
    assert result.summary.hosts_up == 0
    assert result.summary.total_open_ports == 0
    assert result.summary.total_ports == 0
