"""Secure, non-shell Nmap subprocess execution wrapper."""

import shutil
import subprocess
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path

from fastapi.concurrency import run_in_threadpool

from app.scanner.target_validator import TargetValidator


class NmapScannerError(Exception):
    """Base exception for Nmap scanner execution failures."""


class NmapNotFoundError(NmapScannerError):
    """Raised when the configured Nmap executable cannot be located."""


class NmapTimeoutError(NmapScannerError):
    """Raised when Nmap execution exceeds the configured timeout."""


class NmapExecutionError(NmapScannerError):
    """Raised when Nmap exits with an error or fails to produce valid output."""


@dataclass(frozen=True)
class ScanExecutionResult:
    """Raw output and timing details captured from a completed Nmap subprocess."""

    target: str
    command: list[str]
    xml_output: str
    stderr: str
    return_code: int
    started_at: datetime
    completed_at: datetime


class NmapScanner:
    """Executes Nmap safely with argument-list subprocess calls and strict target validation."""

    def __init__(self, binary: str, timeout: int, validator: TargetValidator) -> None:
        self.binary = binary.strip()
        self.timeout = timeout
        self.validator = validator

    def resolve_binary(self) -> str:
        """Locate the Nmap binary on PATH or at an explicit filesystem path."""
        candidate = Path(self.binary)
        if candidate.is_absolute() or any(sep in self.binary for sep in ("/", "\\")):
            if candidate.is_file():
                return str(candidate)
            raise NmapNotFoundError(
                f"Configured Nmap binary '{self.binary}' was not found. "
                "Install Nmap or update NMAP_BINARY."
            )

        resolved = shutil.which(self.binary)
        if not resolved:
            raise NmapNotFoundError(
                f"Nmap executable '{self.binary}' was not found in PATH. "
                "Install Nmap (https://nmap.org/download.html) or configure NMAP_BINARY."
            )
        return resolved

    @staticmethod
    def build_command(executable: str, target: str) -> list[str]:
        """Build the conservative, non-intrusive Nmap discovery and service-detection command."""
        return [
            executable,
            "-sT",
            "-sV",
            "--version-light",
            "-T3",
            "--top-ports",
            "100",
            "-n",
            "--reason",
            "--host-timeout",
            "2m",
            "--max-retries",
            "2",
            "-oX",
            "-",
            target,
        ]

    def scan(self, target: str) -> ScanExecutionResult:
        """Validate target, run Nmap synchronously without a shell, and return XML output."""
        validated = self.validator.validate(target)
        executable = self.resolve_binary()
        command = self.build_command(executable, validated.normalized)

        started_at = datetime.now(timezone.utc)
        try:
            completed = subprocess.run(
                command,
                shell=False,
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=self.timeout,
                check=False,
            )
        except subprocess.TimeoutExpired as exc:
            raise NmapTimeoutError(
                f"Nmap scan for target '{validated.normalized}' timed out after {self.timeout}s."
            ) from exc
        except FileNotFoundError as exc:
            raise NmapNotFoundError(
                f"Nmap executable '{executable}' could not be executed."
            ) from exc
        except OSError as exc:
            raise NmapExecutionError(
                f"Failed to launch Nmap process: {exc}"
            ) from exc

        completed_at = datetime.now(timezone.utc)

        if completed.returncode != 0:
            stderr_summary = (completed.stderr or "").strip() or "No diagnostic output."
            raise NmapExecutionError(
                f"Nmap exited with status {completed.returncode}: {stderr_summary}"
            )

        if not (completed.stdout or "").strip():
            raise NmapExecutionError("Nmap completed without producing XML output.")

        return ScanExecutionResult(
            target=validated.normalized,
            command=command,
            xml_output=completed.stdout,
            stderr=completed.stderr or "",
            return_code=completed.returncode,
            started_at=started_at,
            completed_at=completed_at,
        )

    async def scan_async(self, target: str) -> ScanExecutionResult:
        """Execute the blocking scan inside FastAPI's worker threadpool."""
        return await run_in_threadpool(self.scan, target)
