"""Unit tests for persistent JSON ScanStorage."""

from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest

from app.scanner.data_normalizer import DataNormalizer
from app.scanner.nmap_parser import NmapXMLParser
from app.services.scan_storage import InvalidScanIdError, ScanNotFoundError, ScanStorage


def test_save_get_and_list_scans(tmp_path: Path, sample_nmap_xml: str) -> None:
    scans_dir = tmp_path / "datasets" / "scans"
    storage = ScanStorage(scans_dir=scans_dir)
    parsed = NmapXMLParser().parse(sample_nmap_xml)
    normalizer = DataNormalizer()

    t1 = datetime(2026, 12, 10, 10, 0, 0, tzinfo=timezone.utc)
    t2 = t1 + timedelta(minutes=5)

    scan1 = normalizer.normalize(parsed, target="127.0.0.1", started_at=t1, completed_at=t1)
    scan2 = normalizer.normalize(parsed, target="::1", started_at=t2, completed_at=t2)

    path1 = storage.save_scan(scan1)
    storage.save_scan(scan2)

    assert path1 == scans_dir.resolve() / f"{scan1.scan_id}.json"
    assert path1.is_file()
    assert list(scans_dir.glob("*.tmp")) == []

    loaded = storage.get_scan(scan1.scan_id)
    assert loaded.scan_id == scan1.scan_id
    assert loaded.target == "127.0.0.1"
    assert loaded.summary.total_open_ports == 2

    listing = storage.list_scans()
    assert len(listing) == 2
    assert listing[0].scan_id == scan2.scan_id  # newest first
    assert listing[1].scan_id == scan1.scan_id


@pytest.mark.parametrize(
    "bad_id",
    [
        "../secret",
        "..\\secret",
        "not-a-uuid",
        "12345678-1234-1234-1234-123456789012/../../evil",
    ],
)
def test_rejects_path_traversal_and_invalid_scan_ids(tmp_path: Path, bad_id: str) -> None:
    storage = ScanStorage(scans_dir=tmp_path / "scans")
    with pytest.raises(InvalidScanIdError):
        storage.get_scan(bad_id)


def test_raises_not_found_for_missing_uuid(tmp_path: Path) -> None:
    storage = ScanStorage(scans_dir=tmp_path / "scans")
    with pytest.raises(ScanNotFoundError):
        storage.get_scan("11111111-2222-3333-4444-555555555555")
