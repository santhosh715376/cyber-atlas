"""Unit tests for CPEMapper."""

from app.vulnerability.cpe_mapper import CPEMapper, CPEProductSpec
from app.vulnerability.models import MappingStatus


def test_maps_verified_products_to_cpe23() -> None:
    mapper = CPEMapper()

    apache = mapper.map_fingerprint(service="http", product="Apache httpd", version="2.4.58")
    assert apache.mapping_status == MappingStatus.MATCHED
    assert apache.cpe == "cpe:2.3:a:apache:http_server:2.4.58:*:*:*:*:*:*:*"
    assert apache.vendor == "apache"
    assert apache.product == "http_server"
    assert apache.confidence == "high"
    assert apache.original_product == "Apache httpd"

    openssh = mapper.map_fingerprint(
        service="ssh",
        product="OpenSSH",
        version="9.6p1 Ubuntu 3ubuntu13",
    )
    assert openssh.mapping_status == MappingStatus.MATCHED
    assert openssh.cpe == "cpe:2.3:a:openbsd:openssh:9.6p1:*:*:*:*:*:*:*"


def test_handles_unknown_product_and_missing_or_wildcard_version() -> None:
    mapper = CPEMapper()

    unknown = mapper.map_fingerprint(service="custom", product="AcmeProprietaryServer", version="1.2.3")
    assert unknown.mapping_status == MappingStatus.UNRESOLVED
    assert unknown.cpe is None
    assert unknown.reason == "No verified product mapping available"

    missing_ver = mapper.map_fingerprint(service="http", product="nginx", version=None)
    assert missing_ver.mapping_status == MappingStatus.UNRESOLVED
    assert missing_ver.cpe is None
    assert "Missing product version" in (missing_ver.reason or "")

    wildcard_ver = mapper.map_fingerprint(service="http", product="Apache httpd", version="2.4.x")
    assert wildcard_ver.mapping_status == MappingStatus.UNRESOLVED
    assert wildcard_ver.cpe is None
    assert "incomplete" in (wildcard_ver.reason or "").lower()


def test_supports_custom_registry_entries() -> None:
    mapper = CPEMapper(extra_mappings={"my-proxy": CPEProductSpec("example", "my_proxy")})
    res = mapper.map_fingerprint(service="http", product="My-Proxy", version="3.1.0")
    assert res.mapping_status == MappingStatus.MATCHED
    assert res.cpe == "cpe:2.3:a:example:my_proxy:3.1.0:*:*:*:*:*:*:*"
