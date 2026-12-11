"""Async Neo4j Bolt client with lifecycle management, parameterized queries, and schema setup."""

import logging
from typing import Any

from neo4j import AsyncDriver, AsyncGraphDatabase
from neo4j.exceptions import AuthError, Neo4jError, ServiceUnavailable
from pydantic import SecretStr

from app.config import Settings

logger = logging.getLogger(__name__)

_SCHEMA_STATEMENTS: tuple[str, ...] = (
    "CREATE CONSTRAINT graph_node_scan_unique IF NOT EXISTS "
    "FOR (n:GraphNode) REQUIRE (n.scan_id, n.node_id) IS UNIQUE",
    "CREATE INDEX graph_node_scan_idx IF NOT EXISTS FOR (n:GraphNode) ON (n.scan_id)",
    "CREATE INDEX graph_node_type_idx IF NOT EXISTS FOR (n:GraphNode) ON (n.node_type)",
)


class Neo4jClientError(Exception):
    """Base exception for Neo4j client errors."""


class Neo4jConnectionError(Neo4jClientError):
    """Raised when Neo4j cannot be reached or authentication fails."""


class Neo4jQueryError(Neo4jClientError):
    """Raised when a parameterized Cypher query fails."""


class Neo4jClient:
    """Manages Neo4j Bolt connectivity, constraints/indexes, and parameterized Cypher queries."""

    def __init__(
        self,
        uri: str,
        username: str,
        password: SecretStr,
        connection_timeout: float = 5.0,
        driver: AsyncDriver | None = None,
    ) -> None:
        self.uri = uri
        self.username = username
        self._password = password
        self.connection_timeout = connection_timeout
        self._driver: AsyncDriver | None = driver
        self._owns_driver = driver is None

    @classmethod
    def from_settings(cls, settings: Settings) -> "Neo4jClient":
        """Build a Neo4jClient from validated Settings without logging secrets."""
        return cls(
            uri=settings.NEO4J_URI,
            username=settings.NEO4J_USERNAME,
            password=settings.NEO4J_PASSWORD,
        )

    def _get_driver(self) -> AsyncDriver:
        if self._driver is None:
            self._driver = AsyncGraphDatabase.driver(
                self.uri,
                auth=(self.username, self._password.get_secret_value()),
                connection_timeout=self.connection_timeout,
            )
            self._owns_driver = True
        return self._driver

    async def close(self) -> None:
        """Close the underlying Neo4j driver if owned by this client."""
        if self._driver is not None and self._owns_driver:
            await self._driver.close()
            self._driver = None

    async def verify_connectivity(self) -> bool:
        """Verify Bolt connectivity and authentication against Neo4j."""
        driver = self._get_driver()
        try:
            await driver.verify_connectivity()
            records = await self.execute_read("RETURN 1 AS ok")
            return bool(records and records[0].get("ok") == 1)
        except AuthError as exc:
            logger.warning("Neo4j authentication failed.")
            raise Neo4jConnectionError("Neo4j authentication failed.") from exc
        except (ServiceUnavailable, OSError) as exc:
            logger.warning("Neo4j connectivity check failed: %s", type(exc).__name__)
            raise Neo4jConnectionError(
                f"Neo4j database unreachable ({type(exc).__name__})."
            ) from exc
        except Neo4jError as exc:
            logger.warning("Neo4j driver error during connectivity check: %s", type(exc).__name__)
            raise Neo4jConnectionError(
                f"Neo4j connectivity error ({type(exc).__name__})."
            ) from exc

    async def execute_read(
        self,
        query: str,
        parameters: dict[str, Any] | None = None,
    ) -> list[dict[str, Any]]:
        """Execute a parameterized read Cypher query and return record dictionaries."""
        driver = self._get_driver()
        try:
            async with driver.session() as session:
                result = await session.run(query, parameters or {})
                return [dict(record.data()) async for record in result]
        except AuthError as exc:
            raise Neo4jConnectionError("Neo4j authentication failed.") from exc
        except (ServiceUnavailable, OSError) as exc:
            raise Neo4jConnectionError(
                f"Neo4j connection lost ({type(exc).__name__})."
            ) from exc
        except Neo4jError as exc:
            raise Neo4jQueryError(f"Neo4j read query failed: {type(exc).__name__}") from exc

    async def execute_write(
        self,
        query: str,
        parameters: dict[str, Any] | None = None,
    ) -> list[dict[str, Any]]:
        """Execute a parameterized write Cypher query inside a write transaction."""
        driver = self._get_driver()
        try:
            async with driver.session() as session:
                async def _tx_work(tx: Any) -> list[dict[str, Any]]:
                    res = await tx.run(query, parameters or {})
                    return [dict(record.data()) async for record in res]

                return await session.execute_write(_tx_work)
        except AuthError as exc:
            raise Neo4jConnectionError("Neo4j authentication failed.") from exc
        except (ServiceUnavailable, OSError) as exc:
            raise Neo4jConnectionError(
                f"Neo4j connection lost ({type(exc).__name__})."
            ) from exc
        except Neo4jError as exc:
            raise Neo4jQueryError(f"Neo4j write query failed: {type(exc).__name__}") from exc

    async def execute_write_batch(
        self,
        statements: list[tuple[str, dict[str, Any]]],
    ) -> list[list[dict[str, Any]]]:
        """Execute multiple parameterized write statements inside one atomic transaction."""
        driver = self._get_driver()
        try:
            async with driver.session() as session:
                async def _tx_work(tx: Any) -> list[list[dict[str, Any]]]:
                    outputs: list[list[dict[str, Any]]] = []
                    for query, params in statements:
                        res = await tx.run(query, params)
                        outputs.append([dict(record.data()) async for record in res])
                    return outputs

                return await session.execute_write(_tx_work)
        except AuthError as exc:
            raise Neo4jConnectionError("Neo4j authentication failed.") from exc
        except (ServiceUnavailable, OSError) as exc:
            raise Neo4jConnectionError(
                f"Neo4j connection lost ({type(exc).__name__})."
            ) from exc
        except Neo4jError as exc:
            raise Neo4jQueryError(f"Neo4j transactional batch failed: {type(exc).__name__}") from exc

    async def ensure_schema(self) -> None:
        """Create idempotent Neo4j 5 constraints and indexes without APOC plugins."""
        for statement in _SCHEMA_STATEMENTS:
            await self.execute_write(statement)
