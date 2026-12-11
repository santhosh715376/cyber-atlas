"""Unit tests for CISAKEVClient."""

from pathlib import Path

import httpx
import pytest

from app.vulnerability.cache_manager import CacheManager
from app.vulnerability.exceptions import KEVClientError
from app.vulnerability.kev_client import CISAKEVClient


@pytest.mark.anyio
async def test_kev_client_loads_caches_and_matches(tmp_path: Path) -> None:
    calls = 0
    feed_payload = {
        "title": "CISA Catalog of Known Exploited Vulnerabilities",
        "vulnerabilities": [
            {
                "cveID": "CVE-2021-44228",
                "vendorProject": "Apache",
                "product": "Log4j2",
                "vulnerabilityName": "Apache Log4j2 Remote Code Execution Vulnerability",
                "dateAdded": "2021-12-10",
                "shortDescription": "Example KEV catalog entry.",
                "requiredAction": "Apply updates per vendor instructions.",
                "dueDate": "2021-12-24",
                "knownRansomwareCampaignUse": "Known",
                "cwes": ["CWE-502"],
            }
        ],
    }

    def handler(_request: httpx.Request) -> httpx.Response:
        nonlocal calls
        calls += 1
        return httpx.Response(200, json=feed_payload)

    cache = CacheManager(cache_dir=tmp_path / "cache", default_ttl_hours=24)
    async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as http_client:
        client = CISAKEVClient(
            feed_url="https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json",
            cache_manager=cache,
            http_client=http_client,
        )
        hit = await client.lookup("cve-2021-44228")
        miss = await client.lookup("CVE-2099-0001")

    assert calls == 1
    assert hit is not None
    assert hit.known_exploited is True
    assert hit.source == "CISA KEV"
    assert hit.date_added == "2021-12-10"
    assert hit.cwe_ids == ["CWE-502"]
    assert miss is None


@pytest.mark.anyio
async def test_kev_client_handles_unavailable_or_malformed_feed() -> None:
    def failing(_request: httpx.Request) -> httpx.Response:
        return httpx.Response(503)

    async with httpx.AsyncClient(transport=httpx.MockTransport(failing)) as http_client:
        client = CISAKEVClient(
            feed_url="https://example.invalid/kev.json",
            http_client=http_client,
        )
        with pytest.raises(KEVClientError):
            await client.load_catalog()

    def malformed(_request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, json={"unexpected": []})

    async with httpx.AsyncClient(transport=httpx.MockTransport(malformed)) as http_client:
        client = CISAKEVClient(
            feed_url="https://example.invalid/kev.json",
            http_client=http_client,
        )
        with pytest.raises(KEVClientError, match="missing"):
            await client.load_catalog()
