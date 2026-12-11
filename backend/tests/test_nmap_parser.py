"""Unit tests for secure NmapXMLParser."""

import pytest

from app.scanner.nmap_parser import NmapXMLParseError, NmapXMLParser, XMLSizeLimitError


def test_parses_sample_nmap_xml_metadata(sample_nmap_xml: str) -> None:
    parser = NmapXMLParser()
    parsed = parser.parse(sample_nmap_xml)

    assert parsed.scanner == "Nmap"
    assert parsed.metadata.nmap_version == "7.95"
    assert parsed.metadata.start_time is not None
    assert parsed.metadata.completion_time is not None
    assert parsed.metadata.elapsed_seconds == pytest.approx(4.12)
    assert "1 IP address" in (parsed.metadata.summary_text or "")
    assert len(parsed.hosts) == 1


def test_parses_empty_scan(empty_scan_xml: str) -> None:
    parser = NmapXMLParser()
    parsed = parser.parse(empty_scan_xml)

    assert parsed.hosts == []
    assert parsed.metadata.nmap_version == "7.95"


def test_rejects_malformed_xml(invalid_scan_xml: str) -> None:
    parser = NmapXMLParser()
    with pytest.raises(NmapXMLParseError, match="Malformed"):
        parser.parse(invalid_scan_xml)


def test_rejects_empty_and_wrong_root_xml() -> None:
    parser = NmapXMLParser()

    with pytest.raises(NmapXMLParseError, match="empty"):
        parser.parse("   ")

    with pytest.raises(NmapXMLParseError, match="Unexpected XML root"):
        parser.parse("<not_nmap><item/></not_nmap>")


def test_blocks_xxe_entities() -> None:
    parser = NmapXMLParser()
    xxe_payload = """<?xml version="1.0"?>
    <!DOCTYPE nmaprun [<!ENTITY xxe SYSTEM "file:///etc/passwd">]>
    <nmaprun scanner="nmap"><host><status state="&xxe;"/></host></nmaprun>
    """
    with pytest.raises(NmapXMLParseError):
        parser.parse(xxe_payload)


def test_enforces_xml_size_limit() -> None:
    parser = NmapXMLParser(max_xml_size_mb=1)
    oversized = "<nmaprun>" + ("A" * (1024 * 1024 + 100)) + "</nmaprun>"
    with pytest.raises(XMLSizeLimitError, match="exceeds limit"):
        parser.parse(oversized)
