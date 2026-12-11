"""Host extraction from parsed Nmap XML host elements."""

from xml.etree.ElementTree import Element

from app.models.scan import AddressRecord, NormalizedHost
from app.scanner.service_analyzer import ServiceAnalyzer, _clean_attr


class HostExtractor:
    """Extracts host identity, status, addresses, and ports from Nmap XML."""

    def __init__(self, service_analyzer: ServiceAnalyzer | None = None) -> None:
        self.service_analyzer = service_analyzer or ServiceAnalyzer()

    def extract_host(self, host_elem: Element) -> NormalizedHost:
        """Extract a normalized host representation from a single <host> element."""
        addresses: list[AddressRecord] = []
        primary_ipv4: str | None = None
        primary_ipv6: str | None = None
        fallback_addr: str | None = None

        for addr_elem in host_elem.findall("address"):
            addr = _clean_attr(addr_elem.attrib.get("addr"))
            if not addr:
                continue
            addr_type = (_clean_attr(addr_elem.attrib.get("addrtype")) or "unknown").lower()
            addresses.append(AddressRecord(address=addr, type=addr_type))
            if addr_type == "ipv4" and primary_ipv4 is None:
                primary_ipv4 = addr
            elif addr_type == "ipv6" and primary_ipv6 is None:
                primary_ipv6 = addr
            elif fallback_addr is None:
                fallback_addr = addr

        ip_address = primary_ipv4 or primary_ipv6 or fallback_addr or "unknown"

        hostnames: list[str] = []
        hostnames_container = host_elem.find("hostnames")
        if hostnames_container is not None:
            for hn_elem in hostnames_container.findall("hostname"):
                name = _clean_attr(hn_elem.attrib.get("name"))
                if name and name not in hostnames:
                    hostnames.append(name)

        status_elem = host_elem.find("status")
        status = (
            (_clean_attr(status_elem.attrib.get("state")) if status_elem is not None else None)
            or "unknown"
        ).lower()
        reason = _clean_attr(status_elem.attrib.get("reason")) if status_elem is not None else None

        ports = self.service_analyzer.analyze_ports(host_elem)
        open_ports = [port for port in ports if port.state == "open"]

        return NormalizedHost(
            ip_address=ip_address,
            addresses=addresses,
            hostname=hostnames[0] if hostnames else None,
            hostnames=hostnames,
            status=status,
            reason=reason,
            open_ports=open_ports,
            ports=ports,
        )

    def extract_hosts(self, root: Element) -> list[NormalizedHost]:
        """Extract all <host> records from an Nmap <nmaprun> root element."""
        return [self.extract_host(host_elem) for host_elem in root.findall("host")]
