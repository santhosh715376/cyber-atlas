"""Secure Nmap XML parser using defusedxml."""

from dataclasses import dataclass
from datetime import datetime, timezone
from xml.etree.ElementTree import Element, ParseError

from defusedxml import DefusedXmlException
from defusedxml import ElementTree as DefusedET

from app.models.scan import NormalizedHost, ScanMetadata
from app.scanner.host_extractor import HostExtractor
from app.scanner.service_analyzer import _clean_attr


class NmapXMLParseError(Exception):
    """Raised when Nmap XML output is invalid, unsafe, or malformed."""


class XMLSizeLimitError(NmapXMLParseError):
    """Raised when XML payload exceeds the configured maximum size."""


@dataclass(frozen=True)
class ParsedNmapScan:
    """Structured result extracted from Nmap XML before final normalization."""

    scanner: str
    metadata: ScanMetadata
    hosts: list[NormalizedHost]


def _epoch_to_utc_iso(raw_epoch: str | None) -> str | None:
    cleaned = _clean_attr(raw_epoch)
    if cleaned is None:
        return None
    try:
        ts = float(cleaned)
    except ValueError:
        return None
    return datetime.fromtimestamp(ts, tz=timezone.utc).isoformat()


def _parse_optional_float(raw_value: str | None) -> float | None:
    cleaned = _clean_attr(raw_value)
    if cleaned is None:
        return None
    try:
        return float(cleaned)
    except ValueError:
        return None


class NmapXMLParser:
    """Validates and parses Nmap XML output into host and metadata structures."""

    def __init__(
        self,
        max_xml_size_mb: int = 10,
        host_extractor: HostExtractor | None = None,
    ) -> None:
        if max_xml_size_mb < 1:
            raise ValueError("max_xml_size_mb must be at least 1.")
        self.max_xml_size_bytes = max_xml_size_mb * 1024 * 1024
        self.host_extractor = host_extractor or HostExtractor()

    def parse(self, xml_content: str) -> ParsedNmapScan:
        """Validate XML size/structure and extract scan metadata and hosts."""
        if not isinstance(xml_content, str) or not xml_content.strip():
            raise NmapXMLParseError("Nmap XML content is empty.")

        xml_bytes = xml_content.encode("utf-8")
        if len(xml_bytes) > self.max_xml_size_bytes:
            raise XMLSizeLimitError(
                f"XML payload size ({len(xml_bytes)} bytes) exceeds limit of "
                f"{self.max_xml_size_bytes} bytes."
            )

        try:
            root: Element = DefusedET.fromstring(xml_bytes)
        except (DefusedXmlException, ParseError, ValueError) as exc:
            raise NmapXMLParseError(f"Malformed or unsafe Nmap XML: {exc}") from exc

        if root.tag != "nmaprun":
            raise NmapXMLParseError(
                f"Unexpected XML root element '<{root.tag}>'; expected '<nmaprun>'."
            )

        raw_scanner = _clean_attr(root.attrib.get("scanner")) or "Nmap"
        scanner_name = "Nmap" if raw_scanner.lower() == "nmap" else raw_scanner

        start_time = _epoch_to_utc_iso(root.attrib.get("start")) or _clean_attr(
            root.attrib.get("startstr")
        )

        completion_time: str | None = None
        elapsed_seconds: float | None = None
        summary_text: str | None = None

        runstats = root.find("runstats")
        if runstats is not None:
            finished = runstats.find("finished")
            if finished is not None:
                completion_time = _epoch_to_utc_iso(finished.attrib.get("time")) or _clean_attr(
                    finished.attrib.get("timestr")
                )
                elapsed_seconds = _parse_optional_float(finished.attrib.get("elapsed"))
                summary_text = _clean_attr(finished.attrib.get("summary"))

        metadata = ScanMetadata(
            nmap_version=_clean_attr(root.attrib.get("version")),
            args=_clean_attr(root.attrib.get("args")),
            start_time=start_time,
            completion_time=completion_time,
            elapsed_seconds=elapsed_seconds,
            summary_text=summary_text,
        )

        hosts = self.host_extractor.extract_hosts(root)
        return ParsedNmapScan(scanner=scanner_name, metadata=metadata, hosts=hosts)
