"""Strict IP/CIDR target validation and allowlist enforcement before Nmap execution."""

import ipaddress
import re
from collections.abc import Sequence
from dataclasses import dataclass

IPNetwork = ipaddress.IPv4Network | ipaddress.IPv6Network

_SAFE_TARGET_PATTERN = re.compile(r"^[0-9a-fA-F:.\/]+$")
_ABSOLUTE_MAX_HOSTS = 256


class TargetValidationError(ValueError):
    """Raised when a scan target is malformed, unauthorized, or exceeds limits."""


@dataclass(frozen=True)
class ValidatedTarget:
    """Validated and normalized target descriptor."""

    original: str
    normalized: str
    network: IPNetwork
    is_cidr: bool
    ip_version: int
    num_addresses: int


class TargetValidator:
    """Validates IPv4/IPv6 addresses and CIDRs against size limits and an allowlist."""

    def __init__(self, allowed_cidrs: Sequence[str] | str, max_hosts: int = _ABSOLUTE_MAX_HOSTS) -> None:
        if max_hosts < 1 or max_hosts > _ABSOLUTE_MAX_HOSTS:
            raise ValueError(f"max_hosts must be between 1 and {_ABSOLUTE_MAX_HOSTS}.")
        self.max_hosts = max_hosts

        if isinstance(allowed_cidrs, str):
            raw_entries = [item.strip() for item in allowed_cidrs.split(",") if item.strip()]
        else:
            raw_entries = [item.strip() for item in allowed_cidrs if item.strip()]

        if not raw_entries:
            raise ValueError("At least one authorized CIDR must be configured in the allowlist.")

        self.allowed_networks: list[IPNetwork] = []
        for entry in raw_entries:
            try:
                self.allowed_networks.append(ipaddress.ip_network(entry, strict=False))
            except ValueError as exc:
                raise ValueError(f"Invalid allowlist CIDR '{entry}': {exc}") from exc

    def validate(self, target: str) -> ValidatedTarget:
        """Validate that target is an authorized IPv4/IPv6 address or bounded CIDR."""
        if not isinstance(target, str):
            raise TargetValidationError("Target must be a string.")

        cleaned = target.strip()
        if not cleaned:
            raise TargetValidationError("Target must not be empty.")

        if cleaned.startswith("-"):
            raise TargetValidationError("Target must not start with '-' (CLI options are forbidden).")

        if any(ch.isspace() for ch in cleaned):
            raise TargetValidationError("Target must not contain whitespace.")

        if "%" in cleaned:
            raise TargetValidationError("IPv6 zone identifiers are not permitted in scan targets.")

        if not _SAFE_TARGET_PATTERN.match(cleaned):
            raise TargetValidationError(
                "Target must be a valid IPv4/IPv6 address or CIDR range; hostnames and special characters are rejected."
            )

        is_cidr = "/" in cleaned
        if is_cidr:
            try:
                network = ipaddress.ip_network(cleaned, strict=True)
            except ValueError as exc:
                raise TargetValidationError(f"Malformed CIDR target '{cleaned}': {exc}") from exc
            normalized = str(network)
        else:
            try:
                addr = ipaddress.ip_address(cleaned)
            except ValueError as exc:
                raise TargetValidationError(f"Invalid IP address or unsupported hostname '{cleaned}'.") from exc
            network = ipaddress.ip_network(f"{addr}/{addr.max_prefixlen}", strict=True)
            normalized = str(addr)

        if network.prefixlen == 0:
            raise TargetValidationError("Unrestricted network ranges (e.g., 0.0.0.0/0 or ::/0) are prohibited.")

        if network.num_addresses > self.max_hosts:
            raise TargetValidationError(
                f"Target range '{normalized}' contains {network.num_addresses} addresses, "
                f"exceeding the maximum limit of {self.max_hosts}."
            )

        if not self._is_authorized(network):
            raise TargetValidationError(
                f"Target '{normalized}' is outside the configured authorized allowlist ({self.format_allowlist()})."
            )

        return ValidatedTarget(
            original=target,
            normalized=normalized,
            network=network,
            is_cidr=is_cidr,
            ip_version=network.version,
            num_addresses=network.num_addresses,
        )

    def _is_authorized(self, network: IPNetwork) -> bool:
        return any(
            network.version == allowed.version and network.subnet_of(allowed)
            for allowed in self.allowed_networks
        )

    def format_allowlist(self) -> str:
        """Return a human-readable summary of authorized networks."""
        return ", ".join(str(net) for net in self.allowed_networks)
