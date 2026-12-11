"""Persistent JSON scan-result storage with UUID validation and atomic writes."""

import json
import os
import tempfile
import uuid
from pathlib import Path

from pydantic import ValidationError

from app.models.scan import ScanListItem, ScanResult


class ScanStorageError(Exception):
    """Base exception for scan storage failures."""


class InvalidScanIdError(ScanStorageError):
    """Raised when a scan ID is not a valid UUID."""


class ScanNotFoundError(ScanStorageError):
    """Raised when the requested scan ID does not exist in storage."""


class ScanStorage:
    """Stores and retrieves completed ScanResult JSON files safely."""

    def __init__(self, scans_dir: Path) -> None:
        self.scans_dir = Path(scans_dir)

    def _ensure_dir(self) -> Path:
        self.scans_dir.mkdir(parents=True, exist_ok=True)
        return self.scans_dir.resolve()

    @staticmethod
    def validate_scan_id(scan_id: str) -> str:
        """Validate and return a canonical lowercase UUID string to prevent path traversal."""
        if not isinstance(scan_id, str):
            raise InvalidScanIdError("Scan ID must be a string.")
        cleaned = scan_id.strip()
        try:
            parsed = uuid.UUID(cleaned)
        except ValueError as exc:
            raise InvalidScanIdError(f"Invalid scan ID format: '{scan_id}'. Expected a UUID.") from exc
        canonical = str(parsed)
        if canonical != cleaned.lower():
            raise InvalidScanIdError(f"Non-canonical scan ID format: '{scan_id}'.")
        return canonical

    def _resolve_scan_path(self, scan_id: str) -> Path:
        canonical_id = self.validate_scan_id(scan_id)
        base_dir = self._ensure_dir()
        target_path = (base_dir / f"{canonical_id}.json").resolve()
        if target_path.parent != base_dir:
            raise InvalidScanIdError("Resolved scan file path escapes the configured storage directory.")
        return target_path

    def save_scan(self, scan_result: ScanResult) -> Path:
        """Persist a ScanResult atomically to datasets/scans/{scan_id}.json."""
        target_path = self._resolve_scan_path(scan_result.scan_id)
        if target_path.exists():
            raise ScanStorageError(f"Scan result '{scan_result.scan_id}' already exists.")

        payload = scan_result.model_dump_json(indent=2)
        base_dir = target_path.parent
        tmp_path: Path | None = None

        try:
            with tempfile.NamedTemporaryFile(
                mode="w",
                encoding="utf-8",
                dir=base_dir,
                prefix=f".{scan_result.scan_id}.",
                suffix=".tmp",
                delete=False,
            ) as tmp_file:
                tmp_path = Path(tmp_file.name)
                tmp_file.write(payload)
                tmp_file.flush()
                os.fsync(tmp_file.fileno())

            os.replace(tmp_path, target_path)
            tmp_path = None
            return target_path
        except OSError as exc:
            raise ScanStorageError(f"Failed to persist scan '{scan_result.scan_id}': {exc}") from exc
        finally:
            if tmp_path is not None and tmp_path.exists():
                tmp_path.unlink(missing_ok=True)

    def get_scan(self, scan_id: str) -> ScanResult:
        """Load and validate a stored ScanResult by UUID."""
        target_path = self._resolve_scan_path(scan_id)
        if not target_path.is_file():
            raise ScanNotFoundError(f"Scan '{scan_id}' was not found.")

        try:
            raw_text = target_path.read_text(encoding="utf-8")
            return ScanResult.model_validate_json(raw_text)
        except (OSError, ValidationError, ValueError) as exc:
            raise ScanStorageError(f"Failed to read stored scan '{scan_id}': {exc}") from exc

    def list_scans(self) -> list[ScanListItem]:
        """List all persisted completed scans ordered newest-first."""
        base_dir = self._ensure_dir()
        items: list[ScanListItem] = []

        for file_path in base_dir.glob("*.json"):
            try:
                self.validate_scan_id(file_path.stem)
                raw_data = json.loads(file_path.read_text(encoding="utf-8"))
                scan = ScanResult.model_validate(raw_data)
            except (InvalidScanIdError, OSError, ValidationError, ValueError):
                continue

            items.append(
                ScanListItem(
                    scan_id=scan.scan_id,
                    target=scan.target,
                    scan_status=scan.scan_status,
                    started_at=scan.started_at,
                    completed_at=scan.completed_at,
                    host_count=scan.summary.total_hosts,
                    open_port_count=scan.summary.total_open_ports,
                )
            )

        items.sort(key=lambda item: item.completed_at, reverse=True)
        return items
