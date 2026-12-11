"""Typed LangGraph state definition for multi-agent security reasoning."""

import operator
from typing import Annotated, Any, TypedDict


def _merge_dicts(left: dict[str, Any], right: dict[str, Any]) -> dict[str, Any]:
    """Merge dictionary updates safely across parallel LangGraph branches."""
    merged = dict(left)
    for key, value in right.items():
        if isinstance(value, dict) and isinstance(merged.get(key), dict):
            merged[key] = _merge_dicts(merged[key], value)
        elif isinstance(value, list) and isinstance(merged.get(key), list):
            merged[key] = list(dict.fromkeys([*merged[key], *value]))
        else:
            merged[key] = value
    return merged


class SecurityState(TypedDict, total=False):
    """Shared state passed across LangGraph security reasoning nodes."""

    scan_id: str
    scan_data: dict[str, Any] | None
    vulnerability_data: dict[str, Any] | None
    reconnaissance_summary: dict[str, Any] | None
    vulnerability_summary: dict[str, Any] | None
    attack_path_candidates: list[dict[str, Any]]
    risk_assessments: list[dict[str, Any]]
    security_report: dict[str, Any] | None
    validation_warnings: Annotated[list[str], operator.add]
    errors: Annotated[list[str], operator.add]
    execution_status: str
    execution_metadata: Annotated[dict[str, Any], _merge_dicts]
