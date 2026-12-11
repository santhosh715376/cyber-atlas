"""Unit tests for rule-based MisconfigurationAnalyzer."""

from app.models.scan import NormalizedHost, PortServiceInfo, ScanResult, ScanSummary
from app.vulnerability.misconfiguration_analyzer import (
    MisconfigurationAnalyzer,
    MisconfigurationRule,
)
from app.vulnerability.models import AssessmentStatus, SeverityLevel


def test_detects_exposure_observations_requiring_validation() -> None:
    scan = ScanResult(
        scan_id="11111111-2222-3333-4444-555555555555",
        target="192.168.56.10",
        started_at="2026-12-10T12:00:00+00:00",
        completed_at="2026-12-10T12:00:05+00:00",
        hosts=[
            NormalizedHost(
                ip_address="192.168.56.10",
                status="up",
                open_ports=[
                    PortServiceInfo(port=21, protocol="tcp", state="open", service="ftp"),
                    PortServiceInfo(port=23, protocol="tcp", state="open", service="telnet"),
                    PortServiceInfo(port=445, protocol="tcp", state="open", service="microsoft-ds"),
                    PortServiceInfo(port=3389, protocol="tcp", state="open", service="ms-wbt-server"),
                    PortServiceInfo(port=6379, protocol="tcp", state="open", service="redis"),
                    PortServiceInfo(port=9200, protocol="tcp", state="open", service="elasticsearch"),
                    PortServiceInfo(port=5432, protocol="tcp", state="open", service="postgresql"),
                    PortServiceInfo(port=5900, protocol="tcp", state="open", service="vnc"),
                    PortServiceInfo(port=80, protocol="tcp", state="open", service="http"),
                ],
            )
        ],
        summary=ScanSummary(total_hosts=1, hosts_up=1, total_open_ports=9, total_ports=9),
    )

    analyzer = MisconfigurationAnalyzer()
    findings = analyzer.analyze(scan)
    rule_ids = {f.rule_id for f in findings}

    assert rule_ids == {
        "MISC-001",
        "MISC-002",
        "MISC-003",
        "MISC-004",
        "MISC-005",
        "MISC-006",
        "MISC-007",
        "MISC-008",
        "MISC-009",
    }
    for finding in findings:
        assert finding.assessment_status == AssessmentStatus.EXPOSURE_OBSERVATION
        assert len(finding.validation_requirements) >= 1


def test_supports_extensible_custom_rules() -> None:
    analyzer = MisconfigurationAnalyzer()
    analyzer.register_rule(
        MisconfigurationRule(
            rule_id="MISC-999",
            rule_name="Custom Test Exposure",
            description="Custom rule match",
            severity=SeverityLevel.LOW,
            potential_impact="Custom impact",
            remediation="Custom remediation",
            confidence="low",
            validation_requirements=("Verify manually",),
            matcher=lambda p: p.port == 12345,
        )
    )
    host = NormalizedHost(
        ip_address="127.0.0.1",
        status="up",
        open_ports=[PortServiceInfo(port=12345, protocol="tcp", state="open", service="custom")],
    )
    findings = analyzer.analyze_host(host)
    assert any(f.rule_id == "MISC-999" for f in findings)
