"""Unit tests for TargetValidator IP/CIDR validation and allowlist enforcement."""

import pytest

from app.scanner.target_validator import TargetValidationError, TargetValidator


def test_accepts_authorized_ipv4_and_ipv6() -> None:
    validator = TargetValidator(allowed_cidrs="127.0.0.1/32,::1/128", max_hosts=256)

    v4 = validator.validate("127.0.0.1")
    assert v4.normalized == "127.0.0.1"
    assert v4.ip_version == 4
    assert v4.is_cidr is False
    assert v4.num_addresses == 1

    v6 = validator.validate("0:0:0:0:0:0:0:1")
    assert v6.normalized == "::1"
    assert v6.ip_version == 6
    assert v6.num_addresses == 1


def test_accepts_authorized_ipv4_and_ipv6_cidrs() -> None:
    validator = TargetValidator(allowed_cidrs="192.168.56.0/24,fd00:10::/120", max_hosts=256)

    v4_cidr = validator.validate("192.168.56.0/28")
    assert v4_cidr.normalized == "192.168.56.0/28"
    assert v4_cidr.is_cidr is True
    assert v4_cidr.num_addresses == 16

    v6_cidr = validator.validate("fd00:10::/124")
    assert v6_cidr.normalized == "fd00:10::/124"
    assert v6_cidr.is_cidr is True
    assert v6_cidr.num_addresses == 16


@pytest.mark.parametrize(
    "bad_target",
    [
        "",
        "   ",
        "localhost",
        "example.com",
        "scanme.nmap.org",
        "999.999.999.999",
        "192.168.56.5/24",
        "-sS",
        "--script=vuln",
        "127.0.0.1 -p 22",
        "127.0.0.1;whoami",
        "fe80::1%eth0",
    ],
)
def test_rejects_hostnames_malformed_ips_and_cli_flags(bad_target: str) -> None:
    validator = TargetValidator(allowed_cidrs="127.0.0.1/32,192.168.56.0/24,::1/128")
    with pytest.raises(TargetValidationError):
        validator.validate(bad_target)


def test_rejects_targets_outside_allowlist() -> None:
    validator = TargetValidator(allowed_cidrs="127.0.0.1/32,::1/128")

    with pytest.raises(TargetValidationError, match="outside the configured authorized allowlist"):
        validator.validate("192.168.56.10")

    with pytest.raises(TargetValidationError, match="outside the configured authorized allowlist"):
        validator.validate("8.8.8.8")


def test_rejects_cidr_not_fully_contained_in_allowlist() -> None:
    validator = TargetValidator(allowed_cidrs="192.168.56.0/24")
    # /23 spans 192.168.56.0 - 192.168.57.255 (exceeds /24 and exceeds 256 limit)
    with pytest.raises(TargetValidationError):
        validator.validate("192.168.56.0/23")

    validator_small = TargetValidator(allowed_cidrs="192.168.56.0/28")
    # /27 is <= 256 addresses, but larger than the authorized /28
    with pytest.raises(TargetValidationError, match="outside the configured authorized allowlist"):
        validator_small.validate("192.168.56.0/27")


def test_rejects_excessive_and_unrestricted_ranges() -> None:
    validator = TargetValidator(allowed_cidrs="10.0.0.0/8,::/64", max_hosts=256)

    with pytest.raises(TargetValidationError, match="exceeding the maximum limit of 256"):
        validator.validate("10.0.0.0/23")

    with pytest.raises(TargetValidationError, match="prohibited"):
        validator.validate("0.0.0.0/0")

    with pytest.raises(TargetValidationError, match="prohibited"):
        validator.validate("::/0")

    with pytest.raises(ValueError):
        TargetValidator(allowed_cidrs="127.0.0.1/32", max_hosts=512)
