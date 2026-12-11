"""Unit tests for ReconnaissanceAgent."""

import pytest

from app.agents.base_agent import EvidenceContext
from app.agents.reconnaissance_agent import ReconnaissanceAgent
from app.models.reasoning import EvidenceReference, ReconHostSummary, ReconnaissanceSummary
from tests.conftest import MockStructuredLLM, make_phase2_scan, make_phase3_analysis


@pytest.mark.anyio
async def test_reconnaissance_agent_returns_grounded_summary() -> None:
    scan = make_phase2_scan()
    analysis = make_phase3_analysis()
    ctx = EvidenceContext.from_datasets(scan, analysis)

    mock_summary = ReconnaissanceSummary(
        total_hosts=1,
        hosts_up=1,
        discovered_hosts=[
            ReconHostSummary(ip_address="127.0.0.1", status="up", open_ports=["80/tcp"]),
            ReconHostSummary(ip_address="10.99.99.99", status="up", open_ports=["22/tcp"]),
        ],
        exposed_services_summary="Observed 127.0.0.1 with HTTP.",
        key_observations=["Open port 80"],
        data_gaps=["Missing hostname"],
        evidence_references=[
            EvidenceReference(source_type="nmap_scan", host_ip="127.0.0.1", port=80, detail="Open 80"),
            EvidenceReference(source_type="nmap_scan", host_ip="10.99.99.99", port=22, detail="Fake"),
        ],
    )

    agent = ReconnaissanceAgent(MockStructuredLLM({ReconnaissanceSummary: mock_summary}))
    summary, warnings = await agent.analyze(scan, evidence_context=ctx)

    assert [h.ip_address for h in summary.discovered_hosts] == ["127.0.0.1"]
    assert len(summary.evidence_references) == 1
    assert any("10.99.99.99" in w for w in warnings)
