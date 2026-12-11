"""Unit tests for ReportAgent."""

import pytest

from app.agents.base_agent import EvidenceContext
from app.agents.report_agent import ReportAgent
from app.models.reasoning import (
    EvidenceReference,
    ReconnaissanceSummary,
    SecurityReport,
    VulnerabilitySummary,
)
from tests.conftest import (
    MockStructuredLLM,
    make_default_mock_llm_responses,
    make_phase2_scan,
    make_phase3_analysis,
)


@pytest.mark.anyio
async def test_report_agent_generates_and_validates_security_report() -> None:
    scan = make_phase2_scan()
    analysis = make_phase3_analysis()
    ctx = EvidenceContext.from_datasets(scan, analysis)
    defaults = make_default_mock_llm_responses()
    report_obj: SecurityReport = defaults[SecurityReport]
    report_obj.evidence.append(
        EvidenceReference(
            source_type="nvd_cve",
            host_ip="127.0.0.1",
            cve_id="CVE-2099-8888",
            detail="Unsupported CVE",
        )
    )

    agent = ReportAgent(MockStructuredLLM({SecurityReport: report_obj}))
    generated, warnings = await agent.generate(
        scan_id=scan.scan_id,
        target=scan.target,
        recon_summary=ReconnaissanceSummary(exposed_services_summary="HTTP + Redis"),
        vuln_summary=VulnerabilitySummary(summary_narrative="CVE-2024-38476"),
        attack_paths=[],
        risk_assessments=[],
        evidence_context=ctx,
    )

    assert generated.executive_summary
    assert len(generated.evidence) == 2
    assert any("CVE-2099-8888" in w for w in warnings)
