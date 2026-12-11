"""Unit tests for Neo4jClient with mocked AsyncDriver."""

from unittest.mock import AsyncMock, MagicMock

import pytest
from neo4j.exceptions import AuthError, ServiceUnavailable
from pydantic import SecretStr

from app.graph.neo4j_client import Neo4jClient, Neo4jConnectionError


def _make_mock_driver(records: list[dict] | None = None):
    records = records or [{"ok": 1}]

    class _MockResult:
        def __init__(self, rows):
            self._rows = rows

        def __aiter__(self):
            async def _gen():
                for row in self._rows:
                    item = MagicMock()
                    item.data.return_value = row
                    yield item

            return _gen()

    mock_session = MagicMock()
    mock_session.run = AsyncMock(return_value=_MockResult(records))

    async def _exec_write(fn):
        tx = MagicMock()
        tx.run = AsyncMock(return_value=_MockResult(records))
        return await fn(tx)

    mock_session.execute_write = AsyncMock(side_effect=_exec_write)
    mock_session.__aenter__ = AsyncMock(return_value=mock_session)
    mock_session.__aexit__ = AsyncMock(return_value=None)

    driver = MagicMock()
    driver.verify_connectivity = AsyncMock(return_value=None)
    driver.session = MagicMock(return_value=mock_session)
    driver.close = AsyncMock(return_value=None)
    return driver


@pytest.mark.anyio
async def test_neo4j_client_verify_connectivity_and_schema() -> None:
    driver = _make_mock_driver()
    client = Neo4jClient(
        uri="bolt://localhost:7687",
        username="neo4j",
        password=SecretStr("secret"),
        driver=driver,
    )

    assert await client.verify_connectivity() is True
    await client.ensure_schema()
    assert driver.session.called


@pytest.mark.anyio
async def test_neo4j_client_handles_auth_and_unavailable_errors() -> None:
    driver = _make_mock_driver()
    driver.verify_connectivity = AsyncMock(side_effect=AuthError("bad creds"))
    client = Neo4jClient("bolt://localhost:7687", "neo4j", SecretStr("bad"), driver=driver)
    with pytest.raises(Neo4jConnectionError, match="authentication"):
        await client.verify_connectivity()

    driver2 = _make_mock_driver()
    driver2.verify_connectivity = AsyncMock(side_effect=ServiceUnavailable("down"))
    client2 = Neo4jClient("bolt://localhost:7687", "neo4j", SecretStr("pass"), driver=driver2)
    with pytest.raises(Neo4jConnectionError, match="unreachable"):
        await client2.verify_connectivity()
