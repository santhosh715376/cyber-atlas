"""Unit tests for EPSSClient."""

from pathlib import Path

import httpx
import pytest

from app.vulnerability.cache_manager import CacheManager
from app.vulnerability.epss_client import EPSSClient
from app.vulnerability.exceptions import EPSSClientError


@pytest.mark.anyio
async def test_epss_client_batch_lookup_caching_and_missing_cve(tmp_path: Path) -> None:
    calls = 0

    def handler(request: httpx.Request) -> httpx.Response:
        nonlocal calls
        calls += 1
        assert "CVE-2024-38476" in request.url.params.get("cve", "")
        return httpx.Response(
            200,
            json={
                "status": "OK",
                "data": [
                    {
                        "cve": "CVE-2024-38476",
                        "epss": "0.421500000",
                        "percentile": "0.973100000",
                        "date": "2026-12-10",
                    }
                ],
            },
        )

    cache = CacheManager(cache_dir=tmp_path / "cache", default_ttl_hours=24)
    async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as http_client:
        client = EPSSClient(
            api_url="https://api.first.org/data/v1/epss",
            cache_manager=cache,
            http_client=http_client,
        )
        res = await client.get_scores(["CVE-2024-38476", "CVE-2099-9999"])
        cached_single = await client.get_score("CVE-2024-38476")

    assert calls == 1
    assert "CVE-2024-38476" in res
    assert "CVE-2099-9999" not in res
    assert res["CVE-2024-38476"].score == pytest.approx(0.4215)
    assert res["CVE-2024-38476"].percentile == pytest.approx(0.9731)
    assert cached_single is not None and cached_single.score_date == "2026-12-10"


@pytest.mark.anyio
async def test_epss_client_validates_score_range_and_api_errors() -> None:
    def out_of_range(_request: httpx.Request) -> httpx.Response:
        return httpx.Response(
            200,
            json={
                "data": [
                    {"cve": "CVE-2024-0001", "epss": "1.5", "percentile": "0.5", "date": "2026-12-10"}
                ]
            },
        )

    async with httpx.AsyncClient(transport=httpx.MockTransport(out_of_range)) as http_client:
        client = EPSSClient(api_url="https://api.first.org/data/v1/epss", http_client=http_client)
        with pytest.raises(EPSSClientError, match="out of range"):
            await client.get_score("CVE-2024-0001")

    def unavailable(_request: httpx.Request) -> httpx.Response:
        return httpx.Response(502)

    async with httpx.AsyncClient(transport=httpx.MockTransport(unavailable)) as http_client:
        client = EPSSClient(api_url="https://api.first.org/data/v1/epss", http_client=http_client)
        with pytest.raises(EPSSClientError):
            await client.get_score("CVE-2024-0001")
