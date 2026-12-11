"""Unit tests for Neo4jGraphRepository idempotent upserts and multi-scan retrieval."""

import json
from unittest.mock import AsyncMock, MagicMock

import pytest

from app.graph.graph_builder import AttackGraphBuilder
from app.graph.graph_serializer import GraphSerializer
from app.graph.neo4j_repository import Neo4jGraphRepository
from tests.conftest import make_phase2_scan, make_phase3_analysis


class _InMemoryMockNeo4jClient:
    """In-memory parameterized Cypher simulator verifying MERGE idempotency and scan isolation."""

    def __init__(self) -> None:
        self.nodes: dict[tuple[str, str], dict] = {}
        self.edges: dict[tuple[str, str], tuple[str, str, dict]] = {}
        self.schema_calls = 0

    async def ensure_schema(self) -> None:
        self.schema_calls += 1

    async def execute_write(self, query: str, parameters: dict | None = None) -> list[dict]:
        params = parameters or {}
        rows = params.get("rows", [])
        if "MERGE (n:GraphNode" in query:
            for row in rows:
                key = (row["scan_id"], row["node_id"])
                self.nodes[key] = dict(row["props"])
        elif "MERGE (src)-[r:" in query:
            for row in rows:
                key = (row["scan_id"], row["relationship_id"])
                self.edges[key] = (
                    row["source_node_id"],
                    row["target_node_id"],
                    dict(row["props"]),
                )
        elif "WHERE NOT r.relationship_id IN" in query:
            scan_id = params["scan_id"]
            keep_rels = set(params["current_rel_ids"])
            before = len(self.edges)
            self.edges = {
                k: v for k, v in self.edges.items() if k[0] != scan_id or k[1] in keep_rels
            }
            return [{"deleted_edges": before - len(self.edges)}]
        elif "WHERE NOT n.node_id IN" in query:
            scan_id = params["scan_id"]
            keep_nodes = set(params["current_node_ids"])
            before_nodes = len(self.nodes)
            self.nodes = {
                k: v for k, v in self.nodes.items() if k[0] != scan_id or k[1] in keep_nodes
            }
            self.edges = {
                k: v
                for k, v in self.edges.items()
                if k[0] != scan_id or (v[0] in keep_nodes and v[1] in keep_nodes)
            }
            return [{"deleted_nodes": before_nodes - len(self.nodes)}]
        elif "DETACH DELETE n" in query:
            scan_id = params["scan_id"]
            self.nodes = {k: v for k, v in self.nodes.items() if k[0] != scan_id}
            self.edges = {k: v for k, v in self.edges.items() if k[0] != scan_id}
        return []

    async def execute_write_batch(self, statements: list[tuple[str, dict]]) -> list[list[dict]]:
        return [await self.execute_write(q, p) for q, p in statements]

    async def execute_read(self, query: str, parameters: dict | None = None) -> list[dict]:
        scan_id = (parameters or {}).get("scan_id")
        if "RETURN count(n) AS total" in query:
            return [{"total": sum(1 for sid, _nid in self.nodes if sid == scan_id)}]
        if "RETURN count(r) AS total" in query:
            return [{"total": sum(1 for sid, _rid in self.edges if sid == scan_id)}]
        if "RETURN properties(n) AS props" in query:
            return [
                {"props": props}
                for (sid, _nid), props in sorted(self.nodes.items())
                if sid == scan_id
            ]
        if "RETURN src.node_id AS src_id" in query:
            return [
                {"src_id": src, "dst_id": dst, "props": props}
                for (sid, _rid), (src, dst, props) in sorted(self.edges.items())
                if sid == scan_id
            ]
        return []


@pytest.mark.anyio
async def test_idempotent_upserts_and_independent_scans() -> None:
    mock_client = _InMemoryMockNeo4jClient()
    repo = Neo4jGraphRepository(mock_client)  # type: ignore[arg-type]

    scan1 = make_phase2_scan("11111111-2222-3333-4444-555555555555")
    analysis1 = make_phase3_analysis(scan1.scan_id)
    g1, _v1, _s1 = AttackGraphBuilder().build(scan1, analysis1, reasoning_result=None)
    ser1 = GraphSerializer.to_serialized_graph(g1, scan1.scan_id)

    # Save twice -> idempotent sync must not duplicate entities
    await repo.save_graph(ser1)
    first_node_count = len(mock_client.nodes)
    first_edge_count = len(mock_client.edges)
    await repo.save_graph(ser1)
    assert len(mock_client.nodes) == first_node_count
    assert len(mock_client.edges) == first_edge_count

    # Save a second independent scan
    scan2 = make_phase2_scan("22222222-3333-4444-5555-666666666666")
    analysis2 = make_phase3_analysis(scan2.scan_id)
    g2, _v2, _s2 = AttackGraphBuilder().build(scan2, analysis2, reasoning_result=None)
    ser2 = GraphSerializer.to_serialized_graph(g2, scan2.scan_id)
    await repo.save_graph(ser2)

    loaded1 = await repo.get_graph_by_scan(scan1.scan_id)
    loaded2 = await repo.get_graph_by_scan(scan2.scan_id)
    assert loaded1 is not None and loaded1.statistics.total_nodes == first_node_count
    assert loaded2 is not None and loaded2.statistics.total_nodes == first_node_count


@pytest.mark.anyio
async def test_sync_reconciles_stale_entities_without_affecting_other_scans() -> None:
    from app.models.reasoning import AttackPathCandidate, SecurityReasoningResult

    mock_client = _InMemoryMockNeo4jClient()
    repo = Neo4jGraphRepository(mock_client)  # type: ignore[arg-type]

    sid1 = "11111111-2222-3333-4444-555555555555"
    sid2 = "22222222-3333-4444-5555-666666666666"
    scan1 = make_phase2_scan(sid1)
    analysis1 = make_phase3_analysis(sid1)
    reasoning_two_paths = SecurityReasoningResult(
        reasoning_id="r-old",
        scan_id=sid1,
        target="127.0.0.1",
        execution_status="completed",
        executed_at="2026-12-10T12:00:00+00:00",
        attack_path_candidates=[
            AttackPathCandidate(
                path_id="AP-KEEP",
                title="Kept Path",
                starting_asset="127.0.0.1",
                confidence="low",
                potential_impact="Kept",
                is_hypothesis=True,
            ),
            AttackPathCandidate(
                path_id="AP-STALE",
                title="Stale Duplicate Path",
                starting_asset="127.0.0.1",
                confidence="low",
                potential_impact="Stale",
                is_hypothesis=True,
            ),
        ],
    )
    g_old, _, _ = AttackGraphBuilder().build(scan1, analysis1, reasoning_two_paths)
    ser_old = GraphSerializer.to_serialized_graph(g_old, sid1)
    await repo.sync_graph(ser_old)

    scan2 = make_phase2_scan(sid2)
    analysis2 = make_phase3_analysis(sid2)
    g2, _, _ = AttackGraphBuilder().build(scan2, analysis2, None)
    await repo.sync_graph(GraphSerializer.to_serialized_graph(g2, sid2))

    reasoning_one_path = reasoning_two_paths.model_copy(
        update={"attack_path_candidates": [reasoning_two_paths.attack_path_candidates[0]]}
    )
    g_new, _, _ = AttackGraphBuilder().build(scan1, analysis1, reasoning_one_path)
    ser_new = GraphSerializer.to_serialized_graph(g_new, sid1)
    sync_stats = await repo.sync_graph(ser_new)

    assert sync_stats["stale_nodes_removed"] == 1
    assert sync_stats["stale_edges_removed"] == 1
    assert sync_stats["verified_nodes"] == len(ser_new.nodes)
    assert sync_stats["verified_edges"] == len(ser_new.edges)

    loaded1 = await repo.get_graph_by_scan(sid1)
    loaded2 = await repo.get_graph_by_scan(sid2)
    assert loaded1 is not None and not any(n.node_id == "ATTACK_PATH:AP-STALE" for n in loaded1.nodes)
    assert loaded2 is not None and loaded2.statistics.total_nodes == len(g2.nodes)
