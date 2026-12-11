"""FastAPI routes for Phase 5 NetworkX attack-path engine and Neo4j knowledge graph."""

import logging
from collections.abc import AsyncIterator

from fastapi import APIRouter, Depends, HTTPException, status

from app.config import Settings, get_settings
from app.graph.graph_models import (
    GraphBuildResponse,
    GraphHealthResponse,
    GraphNodeDetailResponse,
    GraphPathDetailResponse,
    GraphPathsResponse,
    GraphSummaryResponse,
    HostsGraphResponse,
    SerializedGraph,
)
from app.graph.graph_query_service import GraphEntityNotFoundError, GraphQueryService
from app.graph.graph_storage import GraphNotFoundError, GraphStorageError
from app.graph.graph_validator import GraphValidationError
from app.graph.neo4j_client import Neo4jClientError, Neo4jConnectionError
from app.services.reasoning_service import ReasoningNotFoundError
from app.services.scan_storage import InvalidScanIdError, ScanNotFoundError
from app.vulnerability.exceptions import AnalysisNotFoundError

logger = logging.getLogger(__name__)

router = APIRouter(prefix="/api/graph", tags=["Knowledge Graph"])


async def get_graph_query_service(
    settings: Settings = Depends(get_settings),
) -> AsyncIterator[GraphQueryService]:
    """Dependency provider yielding a GraphQueryService and closing Neo4j driver resources."""
    service = GraphQueryService.from_settings(settings)
    try:
        yield service
    finally:
        await service.close()


@router.get(
    "/health",
    response_model=GraphHealthResponse,
    summary="Verify Neo4j knowledge graph connectivity",
    description="Performs a live Neo4j Bolt connectivity and authentication check.",
)
async def graph_health(
    service: GraphQueryService = Depends(get_graph_query_service),
) -> GraphHealthResponse:
    """Verify Neo4j database connectivity."""
    return await service.check_neo4j_health()


@router.post(
    "/{scan_id}/build",
    response_model=GraphBuildResponse,
    status_code=status.HTTP_201_CREATED,
    summary="Build and persist the attack-path knowledge graph",
    description=(
        "Constructs a NetworkX MultiDiGraph from Phase 2, Phase 3, and Phase 4 artifacts, "
        "validates all entities and provenance links, exports JSON to datasets/graphs/, "
        "and idempotently upserts nodes and relationships into Neo4j 5."
    ),
    responses={
        400: {"description": "Invalid scan ID or invalid graph data"},
        404: {"description": "Missing scan, analysis, or reasoning artifact"},
        503: {"description": "Neo4j database is unavailable"},
        500: {"description": "Graph serialization or persistence failure"},
    },
)
async def build_graph(
    scan_id: str,
    service: GraphQueryService = Depends(get_graph_query_service),
) -> GraphBuildResponse:
    """Build, validate, serialize, and persist the scan knowledge graph."""
    try:
        return await service.build_and_persist_graph(scan_id, persist_to_neo4j=True)
    except InvalidScanIdError as exc:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)) from exc
    except (ScanNotFoundError, AnalysisNotFoundError, ReasoningNotFoundError) as exc:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=str(exc)) from exc
    except GraphValidationError as exc:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)) from exc
    except Neo4jConnectionError as exc:
        logger.warning("Neo4j unavailable during graph build.")
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail=str(exc),
        ) from exc
    except (Neo4jClientError, GraphStorageError) as exc:
        logger.error("Graph persistence error: %s", type(exc).__name__)
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail="Failed to serialize or persist knowledge graph.",
        ) from exc


@router.get(
    "/{scan_id}",
    response_model=SerializedGraph,
    summary="Retrieve complete serialized graph",
    responses={
        400: {"description": "Invalid scan ID"},
        404: {"description": "Serialized graph not found"},
    },
)
async def get_graph(
    scan_id: str,
    service: GraphQueryService = Depends(get_graph_query_service),
) -> SerializedGraph:
    """Retrieve the complete serialized graph JSON for scan_id."""
    try:
        return service.get_serialized_graph(scan_id)
    except InvalidScanIdError as exc:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)) from exc
    except GraphNotFoundError as exc:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=str(exc)) from exc
    except GraphStorageError as exc:
        logger.error("Graph load error: %s", type(exc).__name__)
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail="Failed to load serialized graph.",
        ) from exc


@router.get(
    "/{scan_id}/summary",
    response_model=GraphSummaryResponse,
    summary="Retrieve graph statistics and structural metrics",
)
async def get_graph_summary(
    scan_id: str,
    service: GraphQueryService = Depends(get_graph_query_service),
) -> GraphSummaryResponse:
    """Retrieve node/edge statistics, density, and connected component count."""
    try:
        return service.get_graph_overview(scan_id)
    except InvalidScanIdError as exc:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)) from exc
    except GraphNotFoundError as exc:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=str(exc)) from exc


@router.get(
    "/{scan_id}/hosts",
    response_model=HostsGraphResponse,
    summary="Retrieve host subgraphs and relationships",
)
async def get_graph_hosts(
    scan_id: str,
    service: GraphQueryService = Depends(get_graph_query_service),
) -> HostsGraphResponse:
    """Retrieve discovered hosts and their service/weakness relationships."""
    try:
        return service.get_hosts(scan_id)
    except InvalidScanIdError as exc:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)) from exc
    except GraphNotFoundError as exc:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=str(exc)) from exc


@router.get(
    "/{scan_id}/paths",
    response_model=GraphPathsResponse,
    summary="Retrieve analyzed and risk-prioritized attack paths",
)
async def get_graph_paths(
    scan_id: str,
    service: GraphQueryService = Depends(get_graph_query_service),
) -> GraphPathsResponse:
    """Retrieve validated and hypothetical attack-path candidates."""
    try:
        return service.get_attack_paths(scan_id)
    except InvalidScanIdError as exc:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)) from exc
    except (GraphNotFoundError, AnalysisNotFoundError, ReasoningNotFoundError) as exc:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=str(exc)) from exc


@router.get(
    "/{scan_id}/paths/{path_id}",
    response_model=GraphPathDetailResponse,
    summary="Retrieve a specific attack path with evidence and risk score",
)
async def get_graph_path_detail(
    scan_id: str,
    path_id: str,
    service: GraphQueryService = Depends(get_graph_query_service),
) -> GraphPathDetailResponse:
    """Retrieve a specific attack path and its resolved graph entities."""
    try:
        return service.get_path_detail(scan_id, path_id)
    except InvalidScanIdError as exc:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)) from exc
    except (
        GraphNotFoundError,
        GraphEntityNotFoundError,
        AnalysisNotFoundError,
        ReasoningNotFoundError,
    ) as exc:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=str(exc)) from exc


@router.get(
    "/{scan_id}/nodes/{node_id}",
    response_model=GraphNodeDetailResponse,
    summary="Retrieve a graph node and its relationships",
)
async def get_graph_node(
    scan_id: str,
    node_id: str,
    service: GraphQueryService = Depends(get_graph_query_service),
) -> GraphNodeDetailResponse:
    """Retrieve a graph node, degree counts, incident edges, and neighbors."""
    try:
        return service.get_node_relationships(scan_id, node_id)
    except InvalidScanIdError as exc:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)) from exc
    except (GraphNotFoundError, GraphEntityNotFoundError) as exc:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=str(exc)) from exc
