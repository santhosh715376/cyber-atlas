"""Unit tests for NmapScanner subprocess execution and error handling."""

import subprocess
from unittest.mock import MagicMock

import pytest

from app.scanner.nmap_scanner import (
    NmapExecutionError,
    NmapNotFoundError,
    NmapScanner,
    NmapTimeoutError,
)
from app.scanner.target_validator import TargetValidationError, TargetValidator


def _make_scanner(binary: str = "nmap", timeout: int = 30) -> NmapScanner:
    validator = TargetValidator(allowed_cidrs="127.0.0.1/32,::1/128")
    return NmapScanner(binary=binary, timeout=timeout, validator=validator)


def test_scan_builds_conservative_command_without_shell(
    monkeypatch: pytest.MonkeyPatch,
    sample_nmap_xml: str,
) -> None:
    scanner = _make_scanner()
    monkeypatch.setattr("app.scanner.nmap_scanner.shutil.which", lambda _: "C:\\Nmap\\nmap.exe")

    mock_run = MagicMock(
        return_value=subprocess.CompletedProcess(
            args=["C:\\Nmap\\nmap.exe"],
            returncode=0,
            stdout=sample_nmap_xml,
            stderr="",
        )
    )
    monkeypatch.setattr("app.scanner.nmap_scanner.subprocess.run", mock_run)

    result = scanner.scan("127.0.0.1")

    assert result.target == "127.0.0.1"
    assert result.return_code == 0
    assert "<nmaprun" in result.xml_output

    called_cmd = mock_run.call_args.args[0]
    assert called_cmd == [
        "C:\\Nmap\\nmap.exe",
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
        "127.0.0.1",
    ]
    assert mock_run.call_args.kwargs["shell"] is False
    assert mock_run.call_args.kwargs["timeout"] == 30


def test_scan_validates_target_before_subprocess(monkeypatch: pytest.MonkeyPatch) -> None:
    scanner = _make_scanner()
    mock_run = MagicMock()
    monkeypatch.setattr("app.scanner.nmap_scanner.subprocess.run", mock_run)

    with pytest.raises(TargetValidationError):
        scanner.scan("8.8.8.8")

    mock_run.assert_not_called()


def test_scan_raises_when_binary_missing(monkeypatch: pytest.MonkeyPatch) -> None:
    scanner = _make_scanner(binary="nonexistent-nmap-bin")
    monkeypatch.setattr("app.scanner.nmap_scanner.shutil.which", lambda _: None)

    with pytest.raises(NmapNotFoundError, match="was not found"):
        scanner.scan("127.0.0.1")


def test_scan_raises_timeout_error(monkeypatch: pytest.MonkeyPatch) -> None:
    scanner = _make_scanner(timeout=5)
    monkeypatch.setattr("app.scanner.nmap_scanner.shutil.which", lambda _: "/usr/bin/nmap")

    def raise_timeout(*_args, **_kwargs):
        raise subprocess.TimeoutExpired(cmd=["nmap"], timeout=5)

    monkeypatch.setattr("app.scanner.nmap_scanner.subprocess.run", raise_timeout)

    with pytest.raises(NmapTimeoutError, match="timed out after 5s"):
        scanner.scan("127.0.0.1")


def test_scan_raises_on_nonzero_exit_or_empty_output(monkeypatch: pytest.MonkeyPatch) -> None:
    scanner = _make_scanner()
    monkeypatch.setattr("app.scanner.nmap_scanner.shutil.which", lambda _: "/usr/bin/nmap")

    monkeypatch.setattr(
        "app.scanner.nmap_scanner.subprocess.run",
        lambda *_a, **_kw: subprocess.CompletedProcess(
            args=["nmap"], returncode=1, stdout="", stderr="Permission denied"
        ),
    )
    with pytest.raises(NmapExecutionError, match="exited with status 1"):
        scanner.scan("127.0.0.1")

    monkeypatch.setattr(
        "app.scanner.nmap_scanner.subprocess.run",
        lambda *_a, **_kw: subprocess.CompletedProcess(
            args=["nmap"], returncode=0, stdout="   ", stderr=""
        ),
    )
    with pytest.raises(NmapExecutionError, match="without producing XML output"):
        scanner.scan("127.0.0.1")
