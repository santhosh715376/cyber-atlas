"""Unit tests for HostExtractor."""

from defusedxml import ElementTree as DefusedET

from app.scanner.host_extractor import HostExtractor


def test_extracts_multiple_hosts_ipv4_ipv6_and_missing_hostnames(multiple_hosts_xml: str) -> None:
    root = DefusedET.fromstring(multiple_hosts_xml)
    hosts = HostExtractor().extract_hosts(root)

    assert len(hosts) == 3

    first = hosts[0]
    assert first.ip_address == "192.168.56.10"
    assert [(a.address, a.type) for a in first.addresses] == [
        ("192.168.56.10", "ipv4"),
        ("08:00:27:11:22:33", "mac"),
    ]
    assert first.hostname == "web-lab.local"
    assert first.status == "up"
    assert first.reason == "arp-response"
    assert len(first.open_ports) == 2
    assert len(first.ports) == 3

    second = hosts[1]
    assert second.ip_address == "::1"
    assert second.addresses[0].type == "ipv6"
    assert second.hostname is None
    assert second.status == "up"
    assert second.open_ports == []
    assert len(second.ports) == 1

    third = hosts[2]
    assert third.ip_address == "192.168.56.99"
    assert third.status == "down"
    assert third.ports == []
