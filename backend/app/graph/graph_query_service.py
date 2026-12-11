"""Reusable graph construction, Neo4j persistence, and query service."""

from typing import Any

from app.config import Settings
from app.graph.attack_path_analyzer import AttackPathAnalyzer
from app.graph.graph_builder import AttackGraphBuilder
from app.graph.graph_models import (
    GraphBuildResponse,
    GraphEdge,
    GraphHealthResponse,
    GraphNode,
    GraphNodeDetailResponse,
    GraphNodeType,
    GraphPathDetailResponse,
    GraphPathsResponse,
    GraphRelationshipType,
    GraphSummaryResponse,
    HostGraphView,
    HostsGraphResponse,
    RiskWeightedPathResult,
    SerializedGraph,
    make_attack_path_node_id,
    make_host_node_id,
)
from app.graph.graph_serializer import GraphSerializer
from app.graph.graph_storage import GraphNotFoundError, GraphStorage
from app.graph.graph_validator import GraphValidationError
from app.graph.neo4j_client import Neo4jClient, Neo4jClientError
from app.graph.neo4j_repository import Neo4jGraphRepository
from app.graph.networkx_engine import NetworkXEngine
from app.graph.risk_weighted_paths import RiskWeightedPathAnalyzer
from app.services.reasoning_service import ReasoningStorage
from app.services.scan_storage import ScanStorage
from app.vulnerability.analysis_service import AnalysisStorage


class GraphEntityNotFoundError(Exception):
    """Raised when a requested node_id or path_id does not exist in the scan's graph."""


class GraphQueryService:
    """Coordinates graph construction, persistence, and read-only query operations."""

    def __init__(
        self,
        scan_storage: ScanStorage,
        analysis_storage: AnalysisStorage,
        reasoning_storage: ReasoningStorage,
        graph_storage: GraphStorage,
        neo4j_client: Neo4jClient,
        neo4j_repository: Neo4jGraphRepository,
        builder: AttackGraphBuilder | None = None,
        path_analyzer: AttackPathAnalyzer | None = None,
        risk_analyzer: RiskWeightedPathAnalyzer | None = None,
    ) -> None:
        self.scan_storage = scan_storage
        self.analysis_storage = analysis_storage
        self.reasoning_storage = reasoning_storage
        self.graph_storage = graph_storage
        self.neo4j_client = neo4j_client
        self.neo4j_repository = neo4j_repository
        self.builder = builder or AttackGraphBuilder()
        self.path_analyzer = path_analyzer or AttackPathAnalyzer()
        self.risk_analyzer = risk_analyzer or RiskWeightedPathAnalyzer()

    @classmethod
    def from_settings(cls, settings: Settings) -> "GraphQueryService":
        """Build a GraphQueryService wired from application Settings."""
        neo4j_client = Neo4jClient.from_settings(settings)
        return cls(
            scan_storage=ScanStorage(scans_dir=settings.SCANS_DIR),
            analysis_storage=AnalysisStorage(analyses_dir=settings.ANALYSES_DIR),
            reasoning_storage=ReasoningStorage(reasoning_dir=settings.REASONING_DIR),
            graph_storage=GraphStorage(graphs_dir=settings.GRAPHS_DIR),
            neo4j_client=neo4j_client,
            neo4j_repository=Neo4jGraphRepository(neo4j_client),
            path_analyzer=AttackPathAnalyzer(
                max_path_length=settings.GRAPH_MAX_PATH_LENGTH,
                max_paths=settings.GRAPH_MAX_PATHS,
            ),
        )

    async def close(self) -> None:
        """Release underlying Neo4j driver resources."""
        await self.neo4j_client.close()

    async def check_neo4j_health(self) -> GraphHealthResponse:
        """Verify live Neo4j Bolt connectivity and authentication."""
        try:
            ok = await self.neo4j_client.verify_connectivity()
            if ok:
                return GraphHealthResponse(
                    status="healthy",
                    neo4j_connected=True,
                    detail="Connected to Neo4j via Bolt protocol.",
                )
            return GraphHealthResponse(
                status="unhealthy",
                neo4j_connected=False,
                detail="Neo4j did not return expected connectivity check result.",
            )
        except Neo4jClientError as exc:
            return GraphHealthResponse(
                status="unhealthy",
                neo4j_connected=False,
                detail=str(exc),
            )

    async def build_and_persist_graph(
        self,
        scan_id: str,
        persist_to_neo4j: bool = True,
    ) -> GraphBuildResponse:
        """Build NetworkX graph from Phase 2, 3, and 4 JSONs, persist JSON and Neo4j."""
        canonical_id = ScanStorage.validate_scan_id(scan_id)
        scan_result = self.scan_storage.get_scan(canonical_id)
        analysis_result = self.analysis_storage.get_analysis(canonical_id)
        reasoning_result = self.reasoning_storage.get_reasoning(canonical_id)

        nx_graph, validation, stats = self.builder.build(
            scan_result=scan_result,
            analysis_result=analysis_result,
            reasoning_result=reasoning_result,
        )
        if not validation.is_valid:
            raise GraphValidationError("; ".join(validation.errors))

        serialized = GraphSerializer.to_serialized_graph(
            graph=nx_graph,
            scan_id=canonical_id,
            validation_warnings=validation.warnings,
        )
        export_path = self.graph_storage.save_graph(serialized)

        neo4j_persisted = False
        neo4j_status = "skipped"
        if persist_to_neo4j:
            sync_summary = await self.neo4j_repository.sync_graph(serialized)
            neo4j_persisted = True
            neo4j_status = "persisted"
            if sync_summary["stale_nodes_removed"] or sync_summary["stale_edges_removed"]:
                validation.warnings.append(
                    f"Neo4j scan-scoped sync removed {sync_summary['stale_nodes_removed']} stale node(s) "
                    f"and {sync_summary['stale_edges_removed']} stale relationship(s)."
                )

        engine = NetworkXEngine(nx_graph)
        analyzed_paths = self.path_analyzer.analyze(engine, reasoning_result)
        prioritized = self.risk_analyzer.prioritize(analyzed_paths, analysis_result)

        return GraphBuildResponse(
            scan_id=canonical_id,
            graph_type="directed_multigraph",
            neo4j_persisted=neo4j_persisted,
            neo4j_status=neo4j_status,
            json_export_path=str(export_path),
            statistics=stats,
            validation_warnings=validation.warnings,
            prioritized_paths=prioritized,
        )

    def _load_engine(self, scan_id: str) -> tuple[SerializedGraph, NetworkXEngine]:
        serialized = self.graph_storage.load_graph(scan_id)
        nx_graph = GraphSerializer.to_networkx(serialized)
        return serialized, NetworkXEngine(nx_graph)

    def get_serialized_graph(self, scan_id: str) -> SerializedGraph:
        """Retrieve complete serialized graph JSON for scan_id."""
        return self.graph_storage.load_graph(scan_id)

    def get_graph_overview(self, scan_id: str) -> GraphSummaryResponse:
        """Retrieve graph statistics, density, and connected component count."""
        serialized, engine = self._load_engine(scan_id)
        return GraphSummaryResponse(
            scan_id=serialized.scan_id,
            statistics=serialized.statistics,
            density=engine.graph_density(),
            connected_components=len(engine.connected_components()),
            validation_warnings=serialized.validation_warnings,
        )

    def get_hosts(self, scan_id: str) -> HostsGraphResponse:
        """Retrieve all Host subgraphs with their services, weaknesses, and relationships."""
        serialized, _engine = self._load_engine(scan_id)
        nodes_by_id = {n.node_id: n for n in serialized.nodes}
        host_nodes = [n for n in serialized.nodes if n.node_type == GraphNodeType.HOST]

        views: list[HostGraphView] = []
        for host_node in host_nodes:
            host_edges = [
                e for e in serialized.edges if e.source_node_id == host_node.node_id
            ]
            svc_ids = {
                e.target_node_id
                for e in host_edges
                if e.relationship_type in {GraphRelationshipType.HOSTS, GraphRelationshipType.EXPOSES}
            }
            services = [nodes_by_id[sid] for sid in sorted(svc_ids) if sid in nodes_by_id]

            svc_edges = [
                e for e in serialized.edges if e.source_node_id in svc_ids
            ]
            vuln_ids = {
                e.target_node_id
                for e in svc_edges
                if e.relationship_type == GraphRelationshipType.HAS_VULNERABILITY
            }
            misc_ids = {
                e.target_node_id
                for e in svc_edges
                if e.relationship_type == GraphRelationshipType.HAS_MISCONFIGURATION
            }
            vulns = [nodes_by_id[vid] for vid in sorted(vuln_ids) if vid in nodes_by_id]
            miscs = [nodes_by_id[mid] for mid in sorted(misc_ids) if mid in nodes_by_id]

            views.append(
                HostGraphView(
                    host=host_node,
                    services=services,
                    vulnerabilities=vulns,
                    misconfigurations=miscs,
                    edges=[*host_edges, *svc_edges],
                )
            )

        return HostsGraphResponse(
            scan_id=serialized.scan_id,
            total_hosts=len(views),
            hosts=views,
        )

    def get_host_services(self, scan_id: str, host_ip: str) -> list[GraphNode]:
        """Return all Service nodes associated with host_ip."""
        serialized, engine = self._load_engine(scan_id)
        host_id = make_host_node_id(host_ip)
        if host_id not in engine.graph:
            raise GraphEntityNotFoundError(f"Host '{host_ip}' not found in graph '{scan_id}'.")
        nodes_by_id = {n.node_id: n for n in serialized.nodes}
        svc_ids = {
            e.target_node_id
            for e in serialized.edges
            if e.source_node_id == host_id
            and e.relationship_type in {GraphRelationshipType.HOSTS, GraphRelationshipType.EXPOSES}
        }
        return [nodes_by_id[sid] for sid in sorted(svc_ids) if sid in nodes_by_id]

    def get_host_vulnerabilities(self, scan_id: str, host_ip: str) -> list[GraphNode]:
        """Return all Vulnerability nodes linked to services on host_ip."""
        serialized, _engine = self._load_engine(scan_id)
        svc_ids = {s.node_id for s in self.get_host_services(scan_id, host_ip)}
        nodes_by_id = {n.node_id: n for n in serialized.nodes}
        vuln_ids = {
            e.target_node_id
            for e in serialized.edges
            if e.source_node_id in svc_ids
            and e.relationship_type == GraphRelationshipType.HAS_VULNERABILITY
        }
        return [nodes_by_id[vid] for vid in sorted(vuln_ids) if vid in nodes_by_id]

    def get_host_misconfigurations(self, scan_id: str, host_ip: str) -> list[GraphNode]:
        """Return all Misconfiguration nodes linked to services on host_ip."""
        serialized, _engine = self._load_engine(scan_id)
        svc_ids = {s.node_id for s in self.get_host_services(scan_id, host_ip)}
        nodes_by_id = {n.node_id: n for n in serialized.nodes}
        misc_ids = {
            e.target_node_id
            for e in serialized.edges
            if e.source_node_id in svc_ids
            and e.relationship_type == GraphRelationshipType.HAS_MISCONFIGURATION
        }
        return [nodes_by_id[mid] for mid in sorted(misc_ids) if mid in nodes_by_id]

    def get_finding_evidence(self, scan_id: str, finding_node_id: str) -> list[GraphNode]:
        """Return Evidence nodes attached to a finding or asset node."""
        serialized, engine = self._load_engine(scan_id)
        if finding_node_id not in engine.graph:
            raise GraphEntityNotFoundError(
                f"Node '{finding_node_id}' not found in graph '{scan_id}'."
            )
        nodes_by_id = {n.node_id: n for n in serialized.nodes}
        ev_ids = {
            e.target_node_id
            for e in serialized.edges
            if e.source_node_id == finding_node_id
            and e.relationship_type == GraphRelationshipType.EVIDENCED_BY
        }
        return [nodes_by_id[eid] for eid in sorted(ev_ids) if eid in nodes_by_id]

    def get_attack_paths(self, scan_id: str) -> GraphPathsResponse:
        """Analyze and prioritize attack paths for a persisted graph."""
        canonical_id = ScanStorage.validate_scan_id(scan_id)
        _serialized, engine = self._load_engine(canonical_id)
        analysis_result = self.analysis_storage.get_analysis(canonical_id)
        reasoning_result = self.reasoning_storage.get_reasoning(canonical_id)

        analyzed = self.path_analyzer.analyze(engine, reasoning_result)
        prioritized = self.risk_analyzer.prioritize(analyzed, analysis_result)
        return GraphPathsResponse(
            scan_id=canonical_id,
            total_paths=len(analyzed),
            paths=analyzed,
            prioritized_paths=prioritized,
        )

    def get_risk_prioritized_paths(self, scan_id: str) -> list[RiskWeightedPathResult]:
        """Return risk-weighted path prioritization summaries."""
        return self.get_attack_paths(scan_id).prioritized_paths

    def get_path_detail(self, scan_id: str, path_id: str) -> GraphPathDetailResponse:
        """Retrieve a specific attack path with its resolved nodes, edges, and risk score."""
        paths_resp = self.get_attack_paths(scan_id)
        target_path = next((p for p in paths_resp.paths if p.path_id == path_id), None)
        if target_path is None:
            raise GraphEntityNotFoundError(
                f"Attack path '{path_id}' not found in graph '{scan_id}'."
            )
        risk_item = next(
            (r for r in paths_resp.prioritized_paths if r.path_id == path_id),
            None,
        )
        serialized = self.get_serialized_graph(scan_id)
        ap_node_id = make_attack_path_node_id(path_id)
        involved_ids = set(target_path.resolved_node_ids) | {ap_node_id}
        nodes = [n for n in serialized.nodes if n.node_id in involved_ids]
        edges = [
            e
            for e in serialized.edges
            if e.relationship_id in target_path.resolved_relationship_ids
            or e.source_node_id == ap_node_id
        ]
        return GraphPathDetailResponse(
            scan_id=paths_resp.scan_id,
            path=target_path,
            risk_assessment=risk_item,
            nodes=nodes,
            edges=edges,
        )

    def get_node_relationships(self, scan_id: str, node_id: str) -> GraphNodeDetailResponse:
        """Retrieve a node, its incident edges, degree metrics, and immediate neighbors."""
        serialized, engine = self._load_engine(scan_id)
        if node_id not in engine.graph:
            raise GraphEntityNotFoundError(
                f"Node '{node_id}' not found in graph '{scan_id}'."
            )
        nodes_by_id = {n.node_id: n for n in serialized.nodes}
        node = nodes_by_id[node_id]
        incoming = [e for e in serialized.edges if e.target_node_id == node_id]
        outgoing = [e for e in serialized.edges if e.source_node_id == node_id]
        nb_ids = engine.neighbors(node_id)["all"]
        neighbors = [nodes_by_id[nid] for nid in nb_ids if nid in nodes_by_id]

        return GraphNodeDetailResponse(
            scan_id=serialized.scan_id,
            node=node,
            in_degree=engine.in_degree(node_id),
            out_degree=engine.out_degree(node_id),
            incoming_edges=incoming,
            outgoing_edges=outgoing,
            neighbors=neighbors,
        )

    def get_neighborhood(
        self,
        scan_id: str,
        node_id: str,
        depth: int = 1,
        max_nodes: int = 50,
    ) -> dict[str, Any]:
        """Retrieve a bounded multi-hop neighborhood around node_id."""
        _serialized, engine = self._load_engine(scan_id)
        if node_id not in engine.graph:
            raise GraphEntityNotFoundError(
                f"Node '{node_id}' not found in graph '{scan_id}'."
            )
        return engine.get_neighborhood(node_id, depth=depth, max_nodes=max_nodes)
