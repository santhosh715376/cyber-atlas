"""Service functions for checking real Neo4j and Ollama connectivity."""

import logging

import httpx
from neo4j import AsyncGraphDatabase
from neo4j.exceptions import AuthError, Neo4jError, ServiceUnavailable

from app.config import Settings
from app.models.health import DependencyStatus, OllamaDependencyStatus

logger = logging.getLogger(__name__)


async def check_neo4j_health(settings: Settings) -> DependencyStatus:
    """Verify Neo4j Bolt connectivity and authentication with a lightweight query."""
    driver = AsyncGraphDatabase.driver(
        settings.NEO4J_URI,
        auth=(settings.NEO4J_USERNAME, settings.NEO4J_PASSWORD.get_secret_value()),
        connection_timeout=3.0,
    )
    try:
        await driver.verify_connectivity()
        async with driver.session() as session:
            result = await session.run("RETURN 1 AS ok")
            record = await result.single()
            if record and record.get("ok") == 1:
                return DependencyStatus(status="healthy", detail="Connected via Bolt protocol.")
        return DependencyStatus(status="unhealthy", detail="Unexpected query response from Neo4j.")
    except AuthError:
        logger.warning("Neo4j authentication failed during readiness check.")
        return DependencyStatus(status="unhealthy", detail="Authentication failed.")
    except (ServiceUnavailable, Neo4jError, OSError) as exc:
        logger.warning("Neo4j connectivity check failed: %s", type(exc).__name__)
        return DependencyStatus(status="unhealthy", detail=f"Connection failed ({type(exc).__name__}).")
    finally:
        await driver.close()


async def check_ollama_health(settings: Settings) -> OllamaDependencyStatus:
    """Verify Ollama HTTP API reachability and whether the configured model is installed."""
    url = f"{settings.OLLAMA_BASE_URL}/api/tags"
    try:
        async with httpx.AsyncClient(timeout=3.0) as client:
            response = await client.get(url)
            response.raise_for_status()
            payload = response.json()
    except (httpx.HTTPError, ValueError) as exc:
        logger.warning("Ollama connectivity check failed: %s", type(exc).__name__)
        return OllamaDependencyStatus(
            status="unhealthy",
            detail=f"Service unreachable ({type(exc).__name__}).",
            model=settings.OLLAMA_MODEL,
            model_available=False,
        )

    models = payload.get("models", [])
    installed_names = {
        m.get("name", "") for m in models if isinstance(m, dict)
    }
    target = settings.OLLAMA_MODEL
    model_available = target in installed_names or (
        ":" not in target and any(name.startswith(f"{target}:") for name in installed_names)
    )

    if model_available:
        return OllamaDependencyStatus(
            status="healthy",
            detail="Ollama service reachable and configured model is available.",
            model=target,
            model_available=True,
        )
    return OllamaDependencyStatus(
        status="degraded",
        detail="Ollama service reachable, but configured model is not installed.",
        model=target,
        model_available=False,
    )
