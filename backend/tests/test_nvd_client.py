"""Unit tests for NVDClient with mocked HTTP transport and caching."""

import json
from pathlib import Path

import httpx
import pytest
from pydantic import SecretStr

from app.vulnerability.cache_manager import CacheManager
from app.vulnerability.exceptions import NVDClientError
from app.vulnerability.nvd_client import NVDClient


def _sample_nvd_payload() -> dict:
    return {
        "resultsPerPage": 1,
        "startIndex": 0,
        "totalResults": 1,
        "vulnerabilities": [
            {
                "cve": {
                    "id": "CVE-2024-38476",
                    "published": "2024-07-01T10:00:00.000",
                    "lastModified": "2024-07-05T12:00:00.000",
                    "descriptions": [
                        {"lang": "en", "value": "Example Apache HTTP Server vulnerability description."}
                    ],
                    "metrics": {
                        "cvssMetricV31": [
                            {
                                "type": "Primary",
                                "cvssData": {
                                    "version": "3.1",
                                    "vectorString": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N",
                                    "baseScore": 9.1,
                                    "baseSeverity": "CRITICAL",
                                },
                            }
                        ],
                        "cvssMetricV40": [
                            {
                                "type": "Primary",
                                "cvssData": {
                                    "version": "4.0",
                                    "vectorString": "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:N/SC:N/SI:N/SA:N",
                                    "baseScore": 9.3,
                                    "baseSeverity": "CRITICAL",
                                },
                            }
                        ],
                    },
                    "weaknesses": [
                        {"description": [{"lang": "en", "value": "CWE-20"}]}
                    ],
                    "configurations": [
                        {
                            "nodes": [
                                {
                                    "cpeMatch": [
                                        {
                                            "vulnerable": True,
                                            "criteria": "cpe:2.3:a:apache:http_server:*:*:*:*:*:*:*:*",
                                            "versionEndExcluding": "2.4.60",
                                        }
                                    ]
                                }
                            ]
                        }
                    ],
                    "references": [
                        {"url": "https://httpd.apache.org/security/vulnerabilities_24.html"}
                    ],
                }
            }
        ],
    }


@pytest.mark.anyio
async def test_nvd_client_parses_cvss_cwe_applicability_and_caches(tmp_path: Path) -> None:
    calls = 0

    def handler(request: httpx.Request) -> httpx.Response:
        nonlocal calls
        calls += 1
        assert request.headers.get("apiKey") == "test-key"
        return httpx.Response(200, json=_sample_nvd_payload())

    cache = CacheManager(cache_dir=tmp_path / "cache", default_ttl_hours=24)
    async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as http_client:
        client = NVDClient(
            base_url="https://services.nvd.nist.gov/rest/json/cves/2.0",
            api_key=SecretStr("test-key"),
            request_interval_seconds=0.0,
            cache_manager=cache,
            http_client=http_client,
        )
        items = await client.query_by_cpe("cpe:2.3:a:apache:http_server:2.4.58:*:*:*:*:*:*:*")
        # Second call should read from cache without making an HTTP call
        cached_items = await client.query_by_cpe("cpe:2.3:a:apache:http_server:2.4.58:*:*:*:*:*:*:*")

    assert calls == 1
    assert len(items) == 1
    assert len(cached_items) == 1
    cve = items[0]
    assert cve.cve_id == "CVE-2024-38476"
    assert cve.cvss.version == "4.0"
    assert cve.cvss.score == 9.3
    assert cve.cvss_v3 is not None and cve.cvss_v3.score == 9.1
    assert cve.cwe_ids == ["CWE-20"]
    assert "versionEndExcluding=2.4.60" in cve.applicability[0]


@pytest.mark.anyio
async def test_nvd_client_retries_429_and_handles_403_and_invalid_json() -> None:
    attempts = 0

    def rate_limit_then_ok(_request: httpx.Request) -> httpx.Response:
        nonlocal attempts
        attempts += 1
        if attempts == 1:
            return httpx.Response(429, headers={"Retry-After": "0"})
        return httpx.Response(200, json=_sample_nvd_payload())

    async with httpx.AsyncClient(transport=httpx.MockTransport(rate_limit_then_ok)) as http_client:
        client = NVDClient(
            base_url="https://services.nvd.nist.gov/rest/json/cves/2.0",
            request_interval_seconds=0.0,
            http_client=http_client,
        )
        items = await client.query_by_cpe("cpe:2.3:a:apache:http_server:2.4.58:*:*:*:*:*:*:*")
        assert attempts == 2
        assert len(items) == 1

    def forbidden(_request: httpx.Request) -> httpx.Response:
        return httpx.Response(403, text="Forbidden")

    async with httpx.AsyncClient(transport=httpx.MockTransport(forbidden)) as http_client:
        client = NVDClient(
            base_url="https://services.nvd.nist.gov/rest/json/cves/2.0",
            request_interval_seconds=0.0,
            http_client=http_client,
        )
        with pytest.raises(NVDClientError, match="403"):
            await client.query_by_cpe("cpe:2.3:a:apache:http_server:2.4.58:*:*:*:*:*:*:*")

    def bad_json(_request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, content=b"{not-valid-json", headers={"content-type": "application/json"})

    async with httpx.AsyncClient(transport=httpx.MockTransport(bad_json)) as http_client:
        client = NVDClient(
            base_url="https://services.nvd.nist.gov/rest/json/cves/2.0",
            request_interval_seconds=0.0,
            http_client=http_client,
        )
        with pytest.raises(NVDClientError, match="malformed JSON"):
            await client.query_by_cpe("cpe:2.3:a:apache:http_server:2.4.58:*:*:*:*:*:*:*")
