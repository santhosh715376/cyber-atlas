"""Unit tests for VulnerabilityAnalysisService and AnalysisStorage."""

from pathlib import Path
from unittest.mock import AsyncMock

import pytest

from app.models.scan import NormalizedHost, PortServiceInfo, ScanResult, ScanSummary
from app.services.scan_storage import ScanStorage
from app.vulnerability.analysis_service import AnalysisStorage, VulnerabilityAnalysisService
from app.vulnerability.cpe_mapper import CPEMapper
from app.vulnerability.exceptions import AnalysisAlreadyInProgressError, NVDClientError
from app.vulnerability.misconfiguration_analyzer import MisconfigurationAnalyzer
from app.vulnerability.models import CVSSMetrics, EPSSMetrics, KEVInformation, SeverityLevel
from app.vulnerability.nvd_client import NVDCVEItem
from app.vulnerability.risk_analyzer import RiskAnalyzer
from app.vulnerability.vulnerability_correlator import VulnerabilityCorrelator


def _save_sample_scan(scan_storage: ScanStorage, empty: bool = False) -> str:
    scan_id = "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee"
    hosts = (
        []
        if empty
        else [
            NormalizedHost(
                ip_address="127.0.0.1",
                status="up",
                open_ports=[
                    PortServiceInfo(
                        port=80,
                        protocol="tcp",
                        state="open",
                        service="http",
                        product="Apache httpd",
                        version="2.4.58",
                    )
                ],
            )
        ]
    )
    scan = ScanResult(
        scan_id=scan_id,
        target="127.0.0.1",
        started_at="2026-12-10T12:00:00+00:00",
        completed_at="2026-12-10T12:00:05+00:00",
        hosts=hosts,
        summary=ScanSummary(
            total_hosts=len(hosts),
            hosts_up=len(hosts),
            total_open_ports=0 if empty else 1,
            total_ports=0 if empty else 1,
        ),
    )
    scan_storage.save_scan(scan)
    return scan_id


@pytest.mark.anyio
async def test_analyze_scan_preserves_original_scan_and_persists_analysis(tmp_path: Path) -> None:
    scan_storage = ScanStorage(tmp_path / "scans")
    analysis_storage = AnalysisStorage(tmp_path / "analyses")
    scan_id = _save_sample_scan(scan_storage)
    original_scan_text = (tmp_path / "scans" / f"{scan_id}.json").read_text(encoding="utf-8")

    nvd = AsyncMock()
    nvd.query_by_cpe.return_value = [
        NVDCVEItem(
            cve_id="CVE-2024-38476",
            description="Example Apache CVE",
            cvss=CVSSMetrics(version="3.1", score=9.1, severity="CRITICAL"),
        )
    ]
    kev = AsyncMock()
    kev.lookup_many.return_value = {
        "CVE-2024-38476": KEVInformation(cve_id="CVE-2024-38476", date_added="2024-07-08")
    }
    epss = AsyncMock()
    epss.get_scores.return_value = {
        "CVE-2024-38476": EPSSMetrics(score=0.81, percentile=0.99, score_date="2026-12-10")
    }

    service = VulnerabilityAnalysisService(
        scan_storage=scan_storage,
        analysis_storage=analysis_storage,
        correlator=VulnerabilityCorrelator(CPEMapper(), nvd, kev, epss),
        misconfig_analyzer=MisconfigurationAnalyzer(),
        risk_analyzer=RiskAnalyzer(),
        in_progress_registry=set(),
    )

    result = await service.analyze_scan(scan_id)

    assert result.analysis_status == "completed"
    assert result.summary.total_vulnerabilities == 1
    assert result.summary.known_exploited_count == 1
    assert result.summary.total_misconfigurations == 1  # MISC-009 HTTP
    assert (tmp_path / "analyses" / f"{scan_id}.json").is_file()
    # Original Phase 2 scan file must remain unmodified
    assert (tmp_path / "scans" / f"{scan_id}.json").read_text(encoding="utf-8") == original_scan_text

    filtered = service.get_findings(scan_id, severity=SeverityLevel.CRITICAL, known_exploited=True)
    assert filtered.total_vulnerabilities == 1
    assert filtered.total_misconfigurations == 0


@pytest.mark.anyio
async def test_analyze_empty_scan_and_partial_nvd_failure(tmp_path: Path) -> None:
    scan_storage = ScanStorage(tmp_path / "scans")
    analysis_storage = AnalysisStorage(tmp_path / "analyses")
    scan_id = _save_sample_scan(scan_storage, empty=True)

    service = VulnerabilityAnalysisService(
        scan_storage=scan_storage,
        analysis_storage=analysis_storage,
        correlator=VulnerabilityCorrelator(CPEMapper(), AsyncMock(), AsyncMock(), AsyncMock()),
        misconfig_analyzer=MisconfigurationAnalyzer(),
        risk_analyzer=RiskAnalyzer(),
        in_progress_registry=set(),
    )
    empty_res = await service.analyze_scan(scan_id)
    assert empty_res.summary.total_hosts_analyzed == 0
    assert empty_res.vulnerabilities == []
    assert empty_res.misconfigurations == []

    # Test partial analysis when NVD is unavailable on a non-empty scan
    scan_storage2 = ScanStorage(tmp_path / "scans2")
    analysis_storage2 = AnalysisStorage(tmp_path / "analyses2")
    scan_id2 = _save_sample_scan(scan_storage2, empty=False)
    nvd_fail = AsyncMock()
    nvd_fail.query_by_cpe.side_effect = NVDClientError("NVD timeout")
    service2 = VulnerabilityAnalysisService(
        scan_storage=scan_storage2,
        analysis_storage=analysis_storage2,
        correlator=VulnerabilityCorrelator(CPEMapper(), nvd_fail, AsyncMock(), AsyncMock()),
        misconfig_analyzer=MisconfigurationAnalyzer(),
        risk_analyzer=RiskAnalyzer(),
        in_progress_registry=set(),
    )
    partial_res = await service2.analyze_scan(scan_id2)
    assert partial_res.analysis_status == "partial"
    assert "nvd" in partial_res.unavailable_sources
    assert partial_res.summary.total_misconfigurations == 1


@pytest.mark.anyio
async def test_rejects_concurrent_analysis_for_same_scan(tmp_path: Path) -> None:
    scan_storage = ScanStorage(tmp_path / "scans")
    analysis_storage = AnalysisStorage(tmp_path / "analyses")
    scan_id = _save_sample_scan(scan_storage)

    service = VulnerabilityAnalysisService(
        scan_storage=scan_storage,
        analysis_storage=analysis_storage,
        correlator=VulnerabilityCorrelator(CPEMapper(), AsyncMock(), AsyncMock(), AsyncMock()),
        misconfig_analyzer=MisconfigurationAnalyzer(),
        risk_analyzer=RiskAnalyzer(),
        in_progress_registry={scan_id},
    )

    with pytest.raises(AnalysisAlreadyInProgressError):
        await service.analyze_scan(scan_id)
