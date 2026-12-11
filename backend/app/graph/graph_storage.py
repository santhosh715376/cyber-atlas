"""Atomic JSON persistence for serialized NetworkX attack-path graphs."""

from pathlib import Path

import networkx as nx
from pydantic import ValidationError

from app.graph.graph_models import SerializedGraph
from app.graph.graph_serializer import GraphSerializer
from app.services.scan_storage import InvalidScanIdError, ScanStorage
from app.vulnerability.cache_manager import atomic_write_text


class GraphStorageError(Exception):
    """Base exception for graph persistence failures."""


class GraphNotFoundError(GraphStorageError):
    """Raised when no serialized graph exists for the given scan ID."""


class GraphStorage:
    """Stores and reloads SerializedGraph JSON files under datasets/graphs/."""

    def __init__(self, graphs_dir: Path) -> None:
        self.graphs_dir = Path(graphs_dir)

    def _ensure_dir(self) -> Path:
        self.graphs_dir.mkdir(parents=True, exist_ok=True)
        return self.graphs_dir.resolve()

    def _resolve_path(self, scan_id: str) -> Path:
        canonical_id = ScanStorage.validate_scan_id(scan_id)
        base_dir = self._ensure_dir()
        target_path = (base_dir / f"{canonical_id}.json").resolve()
        if target_path.parent != base_dir:
            raise InvalidScanIdError("Resolved graph file path escapes configured directory.")
        return target_path

    def save_graph(self, serialized_graph: SerializedGraph) -> Path:
        """Atomically persist a SerializedGraph to datasets/graphs/{scan_id}.json."""
        target_path = self._resolve_path(serialized_graph.scan_id)
        try:
            return atomic_write_text(target_path, serialized_graph.model_dump_json(indent=2))
        except OSError as exc:
            raise GraphStorageError(
                f"Failed to save graph for scan '{serialized_graph.scan_id}': {exc}"
            ) from exc

    def load_graph(self, scan_id: str) -> SerializedGraph:
        """Load and validate a persisted SerializedGraph by scan UUID."""
        target_path = self._resolve_path(scan_id)
        if not target_path.is_file():
            raise GraphNotFoundError(f"Serialized graph for scan '{scan_id}' not found.")
        try:
            return SerializedGraph.model_validate_json(
                target_path.read_text(encoding="utf-8")
            )
        except (OSError, ValidationError, ValueError) as exc:
            raise GraphStorageError(
                f"Failed to load graph for scan '{scan_id}': {exc}"
            ) from exc

    def load_networkx_graph(self, scan_id: str) -> nx.MultiDiGraph:
        """Load a persisted SerializedGraph and reconstruct a NetworkX MultiDiGraph."""
        serialized = self.load_graph(scan_id)
        return GraphSerializer.to_networkx(serialized)
