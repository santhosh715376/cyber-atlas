"""Integration tests for FastAPI scan routes using TestClient and mocked subprocess."""

import subprocess
from pathlib import Path
from unittest.mock import MagicMock

import pytest
from fastapi.testclient import TestClient

from app.api.scan_routes import get_scan_service
from app.main import app
from app.scanner.data_normalizer import DataNormalizer
from app.scanner.nmap_parser import NmapXMLParser
from app.scanner.nmap_scanner import NmapScanner
from app.scanner.target_validator import TargetValidator
from app.services.scan_service import ScanService
from app.services.scan_storage import ScanStorage


def _build_test_service(
    tmp_path: Path,
    allowed_cidrs: str = "127.0.0.1/32,::1/128",
    binary: str = "nmap",
    timeout: int = 30,
) -> ScanService:
    validator = TargetValidator(allowed_cidrs=allowed_cidrs, max_hosts=256)
    scanner = NmapScanner(binary=binary, timeout=timeout, validator=validator)
    parser = NmapXMLParser(max_xml_size_mb=10)
    normalizer = DataNormalizer()
    storage = ScanStorage(scans_dir=tmp_path / "scans")
    return ScanService(scanner=scanner, parser=parser, normalizer=normalizer, storage=storage)


@pytest.fixture
def client(tmp_path: Path):
    service = _build_test_service(tmp_path)
    app.dependency_overrides[get_scan_service] = lambda: service
    with TestClient(app) as test_client:
        yield test_client
    app.dependency_overrides.clear()


def test_phase1_routes_still_operational(client: TestClient) -> None:
    assert client.get("/").status_code == 200
    assert client.get("/health").status_code == 200
    assert client.get("/docs").status_code == 200


def test_post_list_and_get_scan_success(
    client: TestClient,
    monkeypatch: pytest.MonkeyPatch,
    sample_nmap_xml: str,
) -> None:
    monkeypatch.setattr("app.scanner.nmap_scanner.shutil.which", lambda _: "C:\\Nmap\\nmap.exe")
    monkeypatch.setattr(
        "app.scanner.nmap_scanner.subprocess.run",
        MagicMock(
            return_value=subprocess.CompletedProcess(
                args=["nmap"],
                returncode=0,
                stdout=sample_nmap_xml,
                stderr="",
            )
        ),
    )

    create_resp = client.post("/api/scans", json={"target": "127.0.0.1"})
    assert create_resp.status_code == 201
    created = create_resp.json()
    assert created["target"] == "127.0.0.1"
    assert created["scanner"] == "Nmap"
    assert created["scan_status"] == "completed"
    assert created["summary"]["total_hosts"] == 1
    assert created["summary"]["total_open_ports"] == 2
    assert len(created["hosts"][0]["open_ports"]) == 2
    assert len(created["hosts"][0]["ports"]) == 4

    scan_id = created["scan_id"]

    list_resp = client.get("/api/scans")
    assert list_resp.status_code == 200
    listed = list_resp.json()
    assert listed["total"] == 1
    assert listed["scans"][0]["scan_id"] == scan_id
    assert listed["scans"][0]["open_port_count"] == 2

    get_resp = client.get(f"/api/scans/{scan_id}")
    assert get_resp.status_code == 200
    assert get_resp.json()["scan_id"] == scan_id


def test_post_scan_rejects_unauthorized_target(client: TestClient) -> None:
    resp = client.post("/api/scans", json={"target": "8.8.8.8"})
    assert resp.status_code == 400
    assert "allowlist" in resp.json()["detail"]


def test_post_scan_handles_missing_nmap_binary(
    client: TestClient,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr("app.scanner.nmap_scanner.shutil.which", lambda _: None)
    resp = client.post("/api/scans", json={"target": "127.0.0.1"})
    assert resp.status_code == 503


def test_post_scan_handles_timeout(
    client: TestClient,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr("app.scanner.nmap_scanner.shutil.which", lambda _: "nmap")

    def raise_timeout(*_a, **_kw):
        raise subprocess.TimeoutExpired(cmd=["nmap"], timeout=30)

    monkeypatch.setattr("app.scanner.nmap_scanner.subprocess.run", raise_timeout)
    resp = client.post("/api/scans", json={"target": "127.0.0.1"})
    assert resp.status_code == 504


def test_post_scan_handles_malformed_xml(
    client: TestClient,
    monkeypatch: pytest.MonkeyPatch,
    invalid_scan_xml: str,
) -> None:
    monkeypatch.setattr("app.scanner.nmap_scanner.shutil.which", lambda _: "nmap")
    monkeypatch.setattr(
        "app.scanner.nmap_scanner.subprocess.run",
        MagicMock(
            return_value=subprocess.CompletedProcess(
                args=["nmap"],
                returncode=0,
                stdout=invalid_scan_xml,
                stderr="",
            )
        ),
    )
    resp = client.post("/api/scans", json={"target": "127.0.0.1"})
    assert resp.status_code == 502


def test_get_scan_error_codes(client: TestClient) -> None:
    bad_resp = client.get("/api/scans/not-a-uuid")
    assert bad_resp.status_code == 400

    missing_resp = client.get("/api/scans/11111111-2222-3333-4444-555555555555")
    assert missing_resp.status_code == 404
