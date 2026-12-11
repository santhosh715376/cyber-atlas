"""Port and service evidence extraction from Nmap XML port elements."""

from xml.etree.ElementTree import Element

from app.models.scan import PortServiceInfo


def _clean_attr(value: str | None) -> str | None:
    if value is None:
        return None
    stripped = value.strip()
    return stripped if stripped else None


def _parse_optional_int(value: str | None) -> int | None:
    cleaned = _clean_attr(value)
    if cleaned is None:
        return None
    try:
        return int(cleaned)
    except ValueError:
        return None


class ServiceAnalyzer:
    """Extracts and normalizes port state and service details without inventing data."""

    def analyze_port(self, port_elem: Element) -> PortServiceInfo | None:
        """Extract normalized service and state fields from a single Nmap <port> element."""
        port_raw = _clean_attr(port_elem.attrib.get("portid"))
        if port_raw is None:
            return None
        try:
            port_num = int(port_raw)
        except ValueError:
            return None
        if port_num < 1 or port_num > 65535:
            return None

        protocol = (_clean_attr(port_elem.attrib.get("protocol")) or "unknown").lower()

        state_elem = port_elem.find("state")
        state = (_clean_attr(state_elem.attrib.get("state")) if state_elem is not None else None) or "unknown"
        reason = _clean_attr(state_elem.attrib.get("reason")) if state_elem is not None else None

        service_elem = port_elem.find("service")
        if service_elem is not None:
            service_name = _clean_attr(service_elem.attrib.get("name"))
            product = _clean_attr(service_elem.attrib.get("product"))
            version = _clean_attr(service_elem.attrib.get("version"))
            extrainfo = _clean_attr(service_elem.attrib.get("extrainfo"))
            method = _clean_attr(service_elem.attrib.get("method"))
            confidence = _parse_optional_int(service_elem.attrib.get("conf"))
        else:
            service_name = None
            product = None
            version = None
            extrainfo = None
            method = None
            confidence = None

        return PortServiceInfo(
            port=port_num,
            protocol=protocol,
            state=state.lower(),
            service=service_name,
            product=product,
            version=version,
            extrainfo=extrainfo,
            method=method,
            confidence=confidence,
            reason=reason,
        )

    def analyze_ports(self, host_elem: Element) -> list[PortServiceInfo]:
        """Extract all discovered ports from a host's <ports> element."""
        ports_container = host_elem.find("ports")
        if ports_container is None:
            return []

        results: list[PortServiceInfo] = []
        for port_elem in ports_container.findall("port"):
            parsed = self.analyze_port(port_elem)
            if parsed is not None:
                results.append(parsed)
        return results
