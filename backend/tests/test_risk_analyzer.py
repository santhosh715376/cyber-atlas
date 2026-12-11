"""Unit tests for explainable RiskAnalyzer."""

from app.vulnerability.models import (
    CVSSMetrics,
    EPSSMetrics,
    KEVInformation,
    MisconfigurationFinding,
    SeverityLevel,
    VulnerabilityFinding,
)
from app.vulnerability.risk_analyzer import RiskAnalyzer


def test_kev_and_critical_cvss_produce_critical_priority_with_reasons() -> None:
    finding = VulnerabilityFinding(
        finding_id="f-1",
        host_ip="127.0.0.1",
        port=443,
        protocol="tcp",
        cve_id="CVE-2024-38476",
        cvss=CVSSMetrics(version="3.1", score=9.8, severity="CRITICAL"),
        epss=EPSSMetrics(score=0.92, percentile=0.99),
        known_exploited=True,
        kev_details=KEVInformation(cve_id="CVE-2024-38476", date_added="2024-07-08"),
    )

    risk = RiskAnalyzer().assess_vulnerability(finding, mapping_confidence="high")
    assert risk.priority == SeverityLevel.CRITICAL
    assert risk.score > 90.0
    assert any("CISA KEV" in r for r in risk.reasons)
    assert any("EPSS" in r for r in risk.reasons)
    assert any("CVSS" in r for r in risk.reasons)


def test_uncertain_mapping_reduces_confidence_and_score() -> None:
    finding = VulnerabilityFinding(
        finding_id="f-2",
        host_ip="127.0.0.1",
        port=80,
        protocol="tcp",
        cve_id="CVE-2024-0002",
        cvss=CVSSMetrics(version="3.1", score=5.0, severity="MEDIUM"),
        epss=EPSSMetrics(score=0.05, percentile=0.40),
        known_exploited=False,
    )

    high_conf = RiskAnalyzer().assess_vulnerability(finding, mapping_confidence="high")
    low_conf = RiskAnalyzer().assess_vulnerability(finding, mapping_confidence="medium")
    assert low_conf.confidence == "low"
    assert low_conf.score < high_conf.score
    assert any("reduced" in r.lower() for r in low_conf.reasons)


def test_misconfiguration_remains_exposure_observation() -> None:
    misc = MisconfigurationFinding(
        finding_id="m-1",
        rule_id="MISC-002",
        rule_name="FTP Service Exposure",
        description="FTP exposed",
        severity=SeverityLevel.MEDIUM,
        host_ip="127.0.0.1",
        port=21,
        protocol="tcp",
        service="ftp",
        potential_impact="Cleartext transport",
        remediation="Use SFTP",
        confidence="medium",
        validation_requirements=["Verify anonymous login disabled"],
    )
    risk = RiskAnalyzer().assess_misconfiguration(misc)
    assert risk.priority == SeverityLevel.MEDIUM
    assert any("not treated as confirmed vulnerabilities" in r for r in risk.reasons)
