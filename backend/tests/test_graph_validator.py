"""Unit tests for GraphValidator."""

import networkx as nx

from app.graph.graph_models import GraphNodeType, GraphRelationshipType
from app.graph.graph_validator import GraphValidator
from app.models.reasoning import RelationshipStatus, SecurityReasoningResult
from tests.conftest import make_phase2_scan, make_phase3_analysis


def test_validator_rejects_invalid_cve_unsupported_ip_and_missing_reasoning() -> None:
    scan = make_phase2_scan()
    analysis = make_phase3_analysis(scan.scan_id)
    graph = nx.MultiDiGraph(scan_id=scan.scan_id)

    graph.add_node(
        "HOST:192.0.2.99",
        node_id="HOST:192.0.2.99",
        node_type=GraphNodeType.HOST.value,
        label="192.0.2.99",
        scan_id=scan.scan_id,
        properties={"ip_address": "192.0.2.99"},
    )
    graph.add_node(
        "CVE:CVE-2099-99999",
        node_id="CVE:CVE-2099-99999",
        node_type=GraphNodeType.VULNERABILITY.value,
        label="CVE-2099-99999",
        scan_id=scan.scan_id,
        properties={"cve_id": "CVE-2099-99999"},
    )
    graph.add_edge(
        "HOST:192.0.2.99",
        "CVE:CVE-2099-99999",
        key="REL:bad",
        relationship_id="REL:bad",
        relationship_type=GraphRelationshipType.NEXT_STEP.value,
        relationship_status=RelationshipStatus.OBSERVED.value,
        scan_id=scan.scan_id,
        evidence_references=[],
    )

    result = GraphValidator().validate(graph, scan, analysis, reasoning_result=None)
    assert result.is_valid is False
    assert any("192.0.2.99" in err for err in result.errors)
    assert any("CVE-2099-99999" in err for err in result.errors)
    assert any("lacks Phase 4 reasoning" in err for err in result.errors)
    assert not graph.has_edge("HOST:192.0.2.99", "CVE:CVE-2099-99999", key="REL:bad")


def test_validator_marks_missing_evidence_edge_as_hypothetical_with_warning() -> None:
    scan = make_phase2_scan()
    analysis = make_phase3_analysis(scan.scan_id)
    reasoning = SecurityReasoningResult(
        reasoning_id="r1",
        scan_id=scan.scan_id,
        target="127.0.0.1",
        execution_status="completed",
        executed_at="2026-12-10T12:02:00+00:00",
    )

    graph = nx.MultiDiGraph(scan_id=scan.scan_id)
    graph.add_node(
        "HOST:127.0.0.1",
        node_id="HOST:127.0.0.1",
        node_type=GraphNodeType.HOST.value,
        label="127.0.0.1",
        scan_id=scan.scan_id,
        properties={"ip_address": "127.0.0.1"},
    )
    graph.add_node(
        "CVE:CVE-2024-38476",
        node_id="CVE:CVE-2024-38476",
        node_type=GraphNodeType.VULNERABILITY.value,
        label="CVE-2024-38476",
        scan_id=scan.scan_id,
        properties={"cve_id": "CVE-2024-38476"},
    )
    graph.add_edge(
        "HOST:127.0.0.1",
        "CVE:CVE-2024-38476",
        key="REL:ungrounded",
        relationship_id="REL:ungrounded",
        relationship_type=GraphRelationshipType.RELATED_TO.value,
        relationship_status=RelationshipStatus.OBSERVED.value,
        confidence="high",
        scan_id=scan.scan_id,
        evidence_references=[],
    )

    result = GraphValidator().validate(graph, scan, analysis, reasoning_result=reasoning)
    assert result.is_valid is True
    edge_attrs = graph["HOST:127.0.0.1"]["CVE:CVE-2024-38476"]["REL:ungrounded"]
    assert edge_attrs["relationship_status"] == RelationshipStatus.HYPOTHETICAL.value
    assert edge_attrs["confidence"] == "low"
    assert any("lacks evidence_references" in w for w in result.warnings)
