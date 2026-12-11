"""Base agent, Ollama structured-output wrapper, and evidence grounding validator."""

import asyncio
import ipaddress
import json
import logging
import re
from dataclasses import dataclass, field
from typing import Any, Protocol, TypeVar

import httpx
from langchain_core.messages import HumanMessage, SystemMessage
from langchain_ollama import ChatOllama
from pydantic import BaseModel, ValidationError

from app.config import Settings
from app.models.reasoning import (
    AttackPathCandidate,
    EvidenceReference,
    ReasoningAssumption,
    ReconHostSummary,
    ReconnaissanceSummary,
    RelationshipStatus,
    RiskAssessment,
    SecurityReport,
    VulnerabilitySummary,
)
from app.models.scan import ScanResult
from app.vulnerability.models import VulnerabilityAnalysisResult

logger = logging.getLogger(__name__)

TModel = TypeVar("TModel", bound=BaseModel)

_CVE_REGEX = re.compile(r"\bCVE-\d{4}-\d{4,}\b", re.IGNORECASE)
_IPV4_REGEX = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
_PORT_IN_TEXT_REGEX = re.compile(r"\b(\d{1,5})\s*/\s*(?:tcp|udp)\b", re.IGNORECASE)
_PERMITTED_PHASE4_RELATIONSHIP_TYPES: frozenset[str] = frozenset(
    {
        "HOSTS",
        "EXPOSES",
        "HAS_VULNERABILITY",
        "HAS_MISCONFIGURATION",
        "EVIDENCED_BY",
        "CONTAINS_STEP",
        "NEXT_STEP",
        "POTENTIALLY_ENABLES",
        "EXPOSES_POTENTIAL_VULNERABILITY",
        "RELATED_TO",
    }
)
_CONTRADICTORY_ASSERTION_PATTERNS: tuple[tuple[re.Pattern[str], str], ...] = (
    (
        re.compile(r"\bsmb signing is (?:not required|disabled)\b", re.IGNORECASE),
        "Asserts SMB signing status without authenticated or SMB-dialect verification",
    ),
    (
        re.compile(
            r"\b(?:successfully exploited|confirmed exploitation|confirmed unauthorized access)\b",
            re.IGNORECASE,
        ),
        "Claims confirmed exploitation despite non-intrusive analysis",
    ),
    (
        re.compile(r"\bhost is confirmed vulnerable\b", re.IGNORECASE),
        "Claims host is confirmed vulnerable beyond Nmap/CPE applicability evidence",
    ),
    (
        re.compile(r"\bno vulnerabilities(?: or misconfigurations)?\b", re.IGNORECASE),
        "Claims zero findings when findings exist in Phase 3 analysis",
    ),
)


class AgentExecutionError(Exception):
    """Base exception for Phase 4 agent and LLM execution errors."""


class OllamaUnavailableError(AgentExecutionError):
    """Raised when the Ollama inference server cannot be reached."""


class OllamaModelMissingError(AgentExecutionError):
    """Raised when Ollama is reachable but the configured model is not installed."""


class InvalidLLMOutputError(AgentExecutionError):
    """Raised when the LLM returns malformed or schema-incompatible output."""


class StructuredLLMProtocol(Protocol):
    """Minimal protocol for real or mocked structured LLM clients."""

    model: str
    base_url: str

    async def ensure_available(self) -> None:
        """Verify LLM service and model availability."""
        ...

    async def generate_structured(
        self,
        system_prompt: str,
        user_prompt: str,
        schema: type[TModel],
    ) -> TModel:
        """Invoke the LLM and validate output against schema."""
        ...


def _extract_json_block(raw_text: str) -> str:
    cleaned = raw_text.strip()
    if cleaned.startswith("```"):
        lines = cleaned.splitlines()
        if lines and lines[0].startswith("```"):
            lines = lines[1:]
        if lines and lines[-1].strip() == "```":
            lines = lines[:-1]
        cleaned = "\n".join(lines).strip()
    return cleaned


class OllamaStructuredClient:
    """Wrapper around langchain-ollama ChatOllama with health check and structured validation."""

    def __init__(
        self,
        base_url: str,
        model: str,
        temperature: float = 0.1,
        timeout_seconds: int = 60,
        chat_model: Any | None = None,
    ) -> None:
        self.base_url = base_url.rstrip("/")
        self.model = model
        self.temperature = temperature
        self.timeout_seconds = timeout_seconds
        self._chat_model = chat_model

    @classmethod
    def from_settings(cls, settings: Settings) -> "OllamaStructuredClient":
        """Build an OllamaStructuredClient from application Settings."""
        return cls(
            base_url=settings.OLLAMA_BASE_URL,
            model=settings.OLLAMA_MODEL,
            temperature=settings.OLLAMA_TEMPERATURE,
            timeout_seconds=settings.OLLAMA_TIMEOUT,
        )

    def _get_chat_model(self) -> Any:
        if self._chat_model is None:
            self._chat_model = ChatOllama(
                base_url=self.base_url,
                model=self.model,
                temperature=self.temperature,
                format="json",
                validate_model_on_init=False,
                client_kwargs={"timeout": self.timeout_seconds},
                async_client_kwargs={"timeout": self.timeout_seconds},
            )
        return self._chat_model

    async def ensure_available(self) -> None:
        """Verify Ollama HTTP server and configured model availability via /api/tags."""
        if self._chat_model is not None:
            return
        url = f"{self.base_url}/api/tags"
        try:
            async with httpx.AsyncClient(timeout=min(self.timeout_seconds, 5)) as client:
                response = await client.get(url)
                response.raise_for_status()
                payload = response.json()
        except (httpx.HTTPError, ValueError) as exc:
            raise OllamaUnavailableError(
                f"Ollama service at {self.base_url} is unavailable ({type(exc).__name__})."
            ) from exc

        models = payload.get("models", [])
        installed = {m.get("name", "") for m in models if isinstance(m, dict)}
        found = self.model in installed or (
            ":" not in self.model and any(name.startswith(f"{self.model}:") for name in installed)
        )
        if not found:
            raise OllamaModelMissingError(
                f"Configured Ollama model '{self.model}' is not installed on {self.base_url}."
            )

    async def generate_structured(
        self,
        system_prompt: str,
        user_prompt: str,
        schema: type[TModel],
    ) -> TModel:
        """Invoke ChatOllama and return a validated Pydantic schema instance."""
        await self.ensure_available()
        model = self._get_chat_model()
        messages = [
            SystemMessage(content=system_prompt),
            HumanMessage(content=user_prompt),
        ]

        try:
            structured_runner = model.with_structured_output(schema)
            result = await asyncio.wait_for(
                structured_runner.ainvoke(messages),
                timeout=float(self.timeout_seconds),
            )
        except (httpx.HTTPError, ConnectionError, TimeoutError, asyncio.TimeoutError, OSError) as exc:
            raise OllamaUnavailableError(
                f"Ollama inference request failed ({type(exc).__name__})."
            ) from exc
        except Exception as exc:  # noqa: BLE001
            # Inspect common connection/timeout error class names from httpx/ollama clients
            err_name = type(exc).__name__.lower()
            if any(token in err_name for token in ("connect", "timeout", "network")):
                raise OllamaUnavailableError(
                    f"Ollama inference connection failed ({type(exc).__name__})."
                ) from exc
            if "responseerror" in err_name and "not found" in str(exc).lower():
                raise OllamaModelMissingError(
                    f"Ollama model '{self.model}' was not found."
                ) from exc
            raise InvalidLLMOutputError(
                f"LLM failed to produce valid {schema.__name__} output ({type(exc).__name__})."
            ) from exc

        if isinstance(result, schema):
            return result

        if isinstance(result, BaseModel):
            try:
                return schema.model_validate(result.model_dump())
            except ValidationError as exc:
                raise InvalidLLMOutputError(
                    f"Structured output failed {schema.__name__} validation."
                ) from exc

        if isinstance(result, dict):
            try:
                return schema.model_validate(result)
            except ValidationError as exc:
                raise InvalidLLMOutputError(
                    f"Dictionary output failed {schema.__name__} validation."
                ) from exc

        if isinstance(result, str):
            try:
                parsed_json = json.loads(_extract_json_block(result))
                return schema.model_validate(parsed_json)
            except (ValueError, ValidationError) as exc:
                raise InvalidLLMOutputError(
                    f"Text output could not be parsed as {schema.__name__}."
                ) from exc

        raise InvalidLLMOutputError(
            f"Unexpected output type '{type(result).__name__}' for {schema.__name__}."
        )


@dataclass
class EvidenceContext:
    """Grounded identifier sets extracted from Phase 2 and Phase 3 outputs."""

    allowed_ips: set[str] = field(default_factory=set)
    allowed_ports: set[int] = field(default_factory=set)
    allowed_cves: set[str] = field(default_factory=set)
    allowed_rules: set[str] = field(default_factory=set)

    @classmethod
    def from_datasets(
        cls,
        scan_result: ScanResult,
        analysis_result: VulnerabilityAnalysisResult,
    ) -> "EvidenceContext":
        """Build allowed reference sets strictly from Phase 2 and Phase 3 records."""
        ips: set[str] = set()
        ports: set[int] = set()
        for host in scan_result.hosts:
            if host.ip_address and host.ip_address != "unknown":
                ips.add(host.ip_address)
            for addr in host.addresses:
                if addr.type in {"ipv4", "ipv6"} and addr.address:
                    ips.add(addr.address)
            for port in host.open_ports:
                ports.add(port.port)

        cves = {v.cve_id.upper() for v in analysis_result.vulnerabilities if v.cve_id}
        rules = {m.rule_id for m in analysis_result.misconfigurations if m.rule_id}
        return cls(
            allowed_ips=ips,
            allowed_ports=ports,
            allowed_cves=cves,
            allowed_rules=rules,
        )


def _is_valid_ip_literal(value: str) -> bool:
    try:
        ipaddress.ip_address(value.strip())
        return True
    except ValueError:
        return False


class EvidenceGroundingValidator:
    """Validates LLM outputs against Phase 2 and Phase 3 ground-truth datasets."""

    def __init__(self, context: EvidenceContext) -> None:
        self.context = context

    def _validate_evidence_refs(
        self,
        refs: list[EvidenceReference],
        warnings: list[str],
    ) -> list[EvidenceReference]:
        valid: list[EvidenceReference] = []
        for ref in refs:
            if ref.host_ip and ref.host_ip not in self.context.allowed_ips:
                warnings.append(f"Rejected fabricated IP in evidence reference: {ref.host_ip}")
                continue
            if ref.port and self.context.allowed_ports and ref.port not in self.context.allowed_ports:
                warnings.append(f"Rejected unobserved port {ref.port} in evidence reference.")
                continue
            if ref.cve_id and ref.cve_id.upper() not in self.context.allowed_cves:
                warnings.append(f"Rejected unsupported CVE in evidence reference: {ref.cve_id}")
                continue
            if ref.rule_id and ref.rule_id not in self.context.allowed_rules:
                warnings.append(f"Rejected unsupported rule ID in evidence reference: {ref.rule_id}")
                continue
            if not any([ref.host_ip, ref.port, ref.cve_id, ref.rule_id]):
                warnings.append(
                    "Rejected anchorless evidence reference lacking host_ip, port, cve_id, and rule_id."
                )
                continue
            valid.append(ref)
        return valid

    def _check_text_cves(self, text: str, label: str, warnings: list[str]) -> None:
        for match in _CVE_REGEX.findall(text or ""):
            norm = match.upper()
            if norm not in self.context.allowed_cves:
                warnings.append(f"Flagged unsupported CVE '{norm}' mentioned in {label}.")

    def _check_text_ips(self, text: str, label: str, warnings: list[str]) -> None:
        for match in _IPV4_REGEX.findall(text or ""):
            if _is_valid_ip_literal(match) and match not in self.context.allowed_ips:
                warnings.append(f"Flagged ungrounded IP '{match}' mentioned in {label}.")

    @staticmethod
    def _check_contradictory_text(
        text: str,
        label: str,
        warnings: list[str],
        *,
        has_findings: bool = False,
    ) -> None:
        if not text:
            return
        for pattern, reason in _CONTRADICTORY_ASSERTION_PATTERNS:
            if pattern.search(text):
                if "zero findings" in reason and not has_findings:
                    continue
                warnings.append(f"Contradictory/unverified assertion flagged in {label}: {reason}.")

    def validate_recon_summary(
        self,
        summary: ReconnaissanceSummary,
        scan_result: ScanResult | None = None,
    ) -> tuple[ReconnaissanceSummary, list[str]]:
        """Filter fabricated hosts/IPs and reconcile counts deterministically from Phase 2 scan."""
        warnings: list[str] = []
        valid_hosts = []
        for host in summary.discovered_hosts:
            if host.ip_address not in self.context.allowed_ips:
                warnings.append(
                    f"Rejected fabricated host IP '{host.ip_address}' in reconnaissance summary."
                )
                continue
            valid_hosts.append(host)

        summary.discovered_hosts = valid_hosts

        if scan_result is not None:
            actual_total = len(scan_result.hosts)
            actual_up = sum(1 for h in scan_result.hosts if h.status.lower() == "up")
            actual_open_ports = sum(len(h.open_ports) for h in scan_result.hosts)

            if summary.total_hosts != actual_total:
                warnings.append(
                    f"Reconciled reconnaissance total_hosts from {summary.total_hosts} to ground truth {actual_total}."
                )
                summary.total_hosts = actual_total
            if summary.hosts_up != actual_up:
                warnings.append(
                    f"Reconciled reconnaissance hosts_up from {summary.hosts_up} to ground truth {actual_up}."
                )
                summary.hosts_up = actual_up
            if summary.total_open_ports not in {0, actual_open_ports}:
                warnings.append(
                    f"Reconciled reconnaissance total_open_ports from {summary.total_open_ports} "
                    f"to ground truth {actual_open_ports}."
                )
            summary.total_open_ports = actual_open_ports

            if not summary.discovered_hosts and scan_result.hosts:
                warnings.append(
                    "Reconciled empty discovered_hosts list in reconnaissance summary from Phase 2 scan hosts."
                )
                summary.discovered_hosts = [
                    ReconHostSummary(
                        ip_address=h.ip_address,
                        hostname=h.hostname,
                        status=h.status,
                        open_ports=[
                            f"{p.port}/{p.protocol} ({p.service or 'unknown'})"
                            for p in h.open_ports
                        ],
                    )
                    for h in scan_result.hosts
                ]

        summary.evidence_references = self._validate_evidence_refs(
            summary.evidence_references, warnings
        )
        self._check_text_ips(summary.exposed_services_summary, "reconnaissance summary", warnings)
        self._check_contradictory_text(
            summary.exposed_services_summary, "reconnaissance summary", warnings
        )
        return summary, warnings

    def validate_vulnerability_summary(
        self,
        summary: VulnerabilitySummary,
        analysis_result: VulnerabilityAnalysisResult | None = None,
    ) -> tuple[VulnerabilitySummary, list[str]]:
        """Filter unsupported CVEs/rules and reconcile counts deterministically from Phase 3 analysis."""
        warnings: list[str] = []
        valid_cves: list[str] = []
        for cve in summary.highlighted_cves:
            norm = cve.strip().upper()
            if norm in self.context.allowed_cves:
                if norm not in valid_cves:
                    valid_cves.append(norm)
            else:
                warnings.append(f"Rejected unsupported CVE '{cve}' in vulnerability summary.")

        valid_rules: list[str] = []
        for rule_id in summary.highlighted_misconfigurations:
            if rule_id in self.context.allowed_rules:
                if rule_id not in valid_rules:
                    valid_rules.append(rule_id)
            else:
                warnings.append(
                    f"Rejected unsupported rule '{rule_id}' in vulnerability summary."
                )

        summary.highlighted_cves = valid_cves
        summary.highlighted_misconfigurations = valid_rules

        has_findings = False
        if analysis_result is not None:
            actual_vulns = len(analysis_result.vulnerabilities)
            actual_kev = sum(1 for v in analysis_result.vulnerabilities if v.known_exploited)
            actual_misc = len(analysis_result.misconfigurations)
            actual_unresolved = len(analysis_result.unresolved_services)
            has_findings = (actual_vulns + actual_misc) > 0

            if summary.total_vulnerabilities != actual_vulns:
                warnings.append(
                    f"Reconciled vulnerability total_vulnerabilities from {summary.total_vulnerabilities} "
                    f"to ground truth {actual_vulns}."
                )
                summary.total_vulnerabilities = actual_vulns
            if summary.known_exploited_count != actual_kev:
                warnings.append(
                    f"Reconciled vulnerability known_exploited_count from {summary.known_exploited_count} "
                    f"to ground truth {actual_kev}."
                )
                summary.known_exploited_count = actual_kev
            if summary.total_misconfigurations != actual_misc:
                warnings.append(
                    f"Reconciled vulnerability total_misconfigurations from {summary.total_misconfigurations} "
                    f"to ground truth {actual_misc}."
                )
                summary.total_misconfigurations = actual_misc
            if summary.unresolved_products_count != actual_unresolved:
                warnings.append(
                    f"Reconciled vulnerability unresolved_products_count from {summary.unresolved_products_count} "
                    f"to ground truth {actual_unresolved}."
                )
                summary.unresolved_products_count = actual_unresolved

            if actual_vulns > 0 and not summary.highlighted_cves:
                summary.highlighted_cves = sorted(self.context.allowed_cves)
                warnings.append(
                    "Populated missing highlighted_cves from Phase 3 ground-truth findings."
                )
            if actual_misc > 0 and not summary.highlighted_misconfigurations:
                summary.highlighted_misconfigurations = sorted(self.context.allowed_rules)
                warnings.append(
                    "Populated missing highlighted_misconfigurations from Phase 3 ground-truth findings."
                )

        summary.evidence_references = self._validate_evidence_refs(
            summary.evidence_references, warnings
        )
        self._check_text_cves(summary.summary_narrative, "vulnerability summary", warnings)
        self._check_contradictory_text(
            summary.summary_narrative,
            "vulnerability summary",
            warnings,
            has_findings=has_findings,
        )
        return summary, warnings

    def validate_attack_paths(
        self,
        candidates: list[AttackPathCandidate],
    ) -> tuple[list[AttackPathCandidate], list[str]]:
        """Ground attack-path assets, CVEs, rules, relationships, and confidence against Phase 2/3 data."""
        warnings: list[str] = []
        validated: list[AttackPathCandidate] = []
        seen_ids: set[str] = set()
        seen_signatures: set[tuple[Any, ...]] = set()

        for path in candidates:
            if path.path_id in seen_ids:
                warnings.append(f"Removed duplicate attack path ID '{path.path_id}'.")
                continue
            if _is_valid_ip_literal(path.starting_asset) and path.starting_asset not in self.context.allowed_ips:
                warnings.append(
                    f"Rejected attack path '{path.path_id}': fabricated starting IP '{path.starting_asset}'."
                )
                continue
            if not self.context.allowed_ips:
                warnings.append(
                    f"Rejected attack path '{path.path_id}': no discovered hosts exist in Phase 2 scan."
                )
                continue
            if path.starting_asset not in self.context.allowed_ips:
                warnings.append(
                    f"Rejected attack path '{path.path_id}': starting_asset '{path.starting_asset}' "
                    "does not match an observed Phase 2 host IP."
                )
                continue

            if path.target_asset and _is_valid_ip_literal(path.target_asset) and path.target_asset not in self.context.allowed_ips:
                warnings.append(
                    f"Cleared fabricated target_asset IP '{path.target_asset}' on '{path.path_id}'."
                )
                path.target_asset = None

            valid_intermediates: list[str] = []
            for asset in path.intermediate_assets:
                if asset in self.context.allowed_ips:
                    valid_intermediates.append(asset)
                else:
                    warnings.append(
                        f"Removed ungrounded intermediate asset '{asset}' from '{path.path_id}'."
                    )
            path.intermediate_assets = valid_intermediates

            valid_cves: list[str] = []
            for cve in path.relevant_cves:
                norm = cve.strip().upper()
                if norm in self.context.allowed_cves:
                    if norm not in valid_cves:
                        valid_cves.append(norm)
                else:
                    warnings.append(
                        f"Rejected unsupported CVE '{cve}' in attack path '{path.path_id}'."
                    )
            path.relevant_cves = valid_cves

            valid_rules: list[str] = []
            for rule_id in path.relevant_misconfigurations:
                if rule_id in self.context.allowed_rules:
                    if rule_id not in valid_rules:
                        valid_rules.append(rule_id)
                else:
                    warnings.append(
                        f"Rejected unsupported rule '{rule_id}' in attack path '{path.path_id}'."
                    )
            path.relevant_misconfigurations = valid_rules

            if self.context.allowed_ports:
                valid_services: list[str] = []
                for svc in path.relevant_services:
                    port_match = _PORT_IN_TEXT_REGEX.search(svc) or re.match(r"^(\d{1,5})$", svc.strip())
                    if port_match and int(port_match.group(1)) not in self.context.allowed_ports:
                        warnings.append(
                            f"Rejected unobserved service '{svc}' in attack path '{path.path_id}'."
                        )
                        continue
                    valid_services.append(svc)
                path.relevant_services = valid_services

            signature = (
                path.title.strip().lower(),
                path.starting_asset,
                tuple(sorted(path.relevant_cves)),
                tuple(sorted(path.relevant_misconfigurations)),
                tuple(sorted(path.relevant_services)),
            )
            if signature in seen_signatures:
                warnings.append(
                    f"Removed duplicate attack path candidate '{path.path_id}' ('{path.title}')."
                )
                continue
            seen_ids.add(path.path_id)
            seen_signatures.add(signature)

            valid_nodes = []
            for node in path.nodes:
                if node.host_ip and node.host_ip not in self.context.allowed_ips:
                    warnings.append(
                        f"Removed node '{node.node_id}' with fabricated IP '{node.host_ip}'."
                    )
                    continue
                if node.port and self.context.allowed_ports and node.port not in self.context.allowed_ports:
                    warnings.append(
                        f"Removed node '{node.node_id}' with unobserved port '{node.port}'."
                    )
                    continue
                if node.cve_id and node.cve_id.upper() not in self.context.allowed_cves:
                    warnings.append(
                        f"Removed node '{node.node_id}' referencing unsupported CVE '{node.cve_id}'."
                    )
                    continue
                valid_nodes.append(node)
            path.nodes = valid_nodes

            valid_node_ids = {n.node_id for n in valid_nodes}
            node_by_id = {n.node_id: n for n in valid_nodes}
            valid_relationships = []
            for rel in path.relationships:
                if rel.source_node == rel.target_node:
                    warnings.append(
                        f"Removed self-loop relationship '{rel.source_node}->{rel.target_node}' on '{path.path_id}'."
                    )
                    continue
                if valid_node_ids and (rel.source_node not in valid_node_ids or rel.target_node not in valid_node_ids):
                    warnings.append(
                        f"Removed relationship '{rel.source_node}->{rel.target_node}' referencing invalid node."
                    )
                    continue
                norm_rel_type = rel.relationship_type.strip().upper()
                if norm_rel_type not in _PERMITTED_PHASE4_RELATIONSHIP_TYPES:
                    warnings.append(
                        f"Invalid relationship_type '{rel.relationship_type}' on '{path.path_id}' "
                        "downgraded to hypothetical 'RELATED_TO'."
                    )
                    rel.relationship_type = "RELATED_TO"
                    rel.relationship_status = RelationshipStatus.HYPOTHETICAL
                    rel.confidence = "low"
                else:
                    rel.relationship_type = norm_rel_type

                src_node = node_by_id.get(rel.source_node)
                dst_node = node_by_id.get(rel.target_node)
                if src_node and dst_node and src_node.host_ip and dst_node.host_ip and src_node.host_ip != dst_node.host_ip:
                    rel.relationship_status = RelationshipStatus.HYPOTHETICAL
                    rel.confidence = "low"
                    warnings.append(
                        f"Cross-host relationship '{rel.source_node}->{rel.target_node}' lacks reachability proof; marked hypothetical."
                    )

                rel.evidence_references = self._validate_evidence_refs(
                    rel.evidence_references, warnings
                )
                if not rel.evidence_references:
                    rel.relationship_status = RelationshipStatus.HYPOTHETICAL
                    rel.confidence = "low"
                    warnings.append(
                        f"Downgraded relationship '{rel.source_node}->{rel.target_node}' on '{path.path_id}' "
                        "to hypothetical due to missing valid evidence references."
                    )
                valid_relationships.append(rel)
            path.relationships = valid_relationships

            path.supporting_evidence = self._validate_evidence_refs(
                path.supporting_evidence, warnings
            )

            # Enforce explicit unknown reachability when multi-host lateral claims lack connectivity evidence
            distinct_hosts = {path.starting_asset, *path.intermediate_assets}
            if path.target_asset and _is_valid_ip_literal(path.target_asset):
                distinct_hosts.add(path.target_asset)
            if len(distinct_hosts) > 1 or path.reachability_status not in {"observed", "unknown"}:
                path.reachability_status = "unknown"
            path.is_hypothesis = True

            # Cap confidence deterministically when supporting evidence or relationships are missing/weak
            has_grounded_rel = any(
                r.relationship_status in {RelationshipStatus.OBSERVED, RelationshipStatus.EVIDENCE_SUPPORTED}
                for r in path.relationships
            )
            if not path.supporting_evidence or not path.relationships:
                if path.confidence != "low":
                    warnings.append(
                        f"Downgraded attack path '{path.path_id}' confidence from '{path.confidence}' to 'low' "
                        "due to missing supporting evidence or grounded graph relationships."
                    )
                    path.confidence = "low"
            elif path.confidence == "high" and (
                path.reachability_status == "unknown" or not has_grounded_rel or len(path.missing_evidence) > 0
            ):
                warnings.append(
                    f"Capped attack path '{path.path_id}' confidence from 'high' to 'medium' "
                    "due to unknown reachability or missing validation evidence."
                )
                path.confidence = "medium"

            if not path.required_assumptions:
                path.required_assumptions.append(
                    ReasoningAssumption(
                        assumption_id=f"{path.path_id}-A1",
                        statement=(
                            "Host exposure and service applicability require authenticated or targeted "
                            "verification from the authorized assessment scope."
                        ),
                        impact_if_false="Proposed path may not represent an actionable weakness.",
                        validation_step="Inspect service configuration, patch state, and access controls.",
                    )
                )

            self._check_text_cves(path.potential_impact, f"attack path '{path.path_id}'", warnings)
            self._check_contradictory_text(
                path.potential_impact, f"attack path '{path.path_id}'", warnings
            )
            validated.append(path)

        return validated, warnings

    def validate_risk_assessments(
        self,
        assessments: list[RiskAssessment],
        attack_paths: list[AttackPathCandidate],
    ) -> tuple[list[RiskAssessment], list[str]]:
        """Reconcile contradictory LLM risk metadata without altering Phase 3 reference scores."""
        warnings: list[str] = []
        path_by_id = {p.path_id: p for p in attack_paths}
        for item in assessments:
            self._check_contradictory_text(
                item.explanation, f"risk assessment '{item.target_id}'", warnings
            )
            self._check_text_cves(
                item.explanation, f"risk assessment '{item.target_id}'", warnings
            )
            ev_q = item.evidence_quality.strip().lower()
            matched_path = path_by_id.get(item.target_id)
            if matched_path is not None and matched_path.confidence == "low" and item.relationship_confidence != "low":
                warnings.append(
                    f"Reconciled risk assessment '{item.target_id}' relationship_confidence from "
                    f"'{item.relationship_confidence}' to 'low' matching grounded attack path confidence."
                )
                item.relationship_confidence = "low"
            elif ev_q in {"low", "untrusted", "poor", "insufficient", "none"} and item.relationship_confidence == "high":
                warnings.append(
                    f"Downgraded contradictory high relationship_confidence for '{item.target_id}' "
                    f"given '{item.evidence_quality}' evidence quality."
                )
                item.relationship_confidence = "low"
        return assessments, warnings

    def validate_report(
        self,
        report: SecurityReport,
        *,
        scan_result: ScanResult | None = None,
        analysis_result: VulnerabilityAnalysisResult | None = None,
        recon_summary: ReconnaissanceSummary | None = None,
        vuln_summary: VulnerabilitySummary | None = None,
    ) -> tuple[SecurityReport, list[str]]:
        """Populate deterministic facts, check narrative contradictions, and ground evidence."""
        warnings: list[str] = []
        narrative_warnings: list[str] = []
        report.evidence = self._validate_evidence_refs(report.evidence, warnings)
        has_findings = bool(self.context.allowed_cves or self.context.allowed_rules)

        # Build verified ground-truth statistics directly from Phase 2 & Phase 3 datasets
        verified: dict[str, Any] = {}
        if scan_result is not None:
            open_services = [
                f"{h.ip_address}:{p.port}/{p.protocol} ({p.service or 'unknown'})"
                for h in scan_result.hosts
                for p in h.open_ports
            ]
            verified.update(
                {
                    "scan_id": scan_result.scan_id,
                    "target": scan_result.target,
                    "total_hosts": len(scan_result.hosts),
                    "hosts_up": sum(1 for h in scan_result.hosts if h.status.lower() == "up"),
                    "total_open_ports": sum(len(h.open_ports) for h in scan_result.hosts),
                    "open_services": open_services,
                }
            )
        elif recon_summary is not None:
            verified.update(
                {
                    "total_hosts": recon_summary.total_hosts,
                    "hosts_up": recon_summary.hosts_up,
                    "total_open_ports": recon_summary.total_open_ports,
                }
            )

        if analysis_result is not None:
            cve_ids = sorted({v.cve_id for v in analysis_result.vulnerabilities if v.cve_id})
            misc_rules = sorted({m.rule_id for m in analysis_result.misconfigurations if m.rule_id})
            kev_count = sum(1 for v in analysis_result.vulnerabilities if v.known_exploited)
            verified.update(
                {
                    "total_vulnerabilities": len(analysis_result.vulnerabilities),
                    "known_exploited_count": kev_count,
                    "total_misconfigurations": len(analysis_result.misconfigurations),
                    "unresolved_services": len(analysis_result.unresolved_services),
                    "highlighted_cves": cve_ids,
                    "highlighted_misconfigurations": misc_rules,
                    "severity_breakdown": dict(analysis_result.summary.severity_breakdown),
                }
            )
            has_findings = (len(analysis_result.vulnerabilities) + len(analysis_result.misconfigurations)) > 0

            # Build deterministic factual baseline independent of LLM narrative
            host_total = verified.get("total_hosts", analysis_result.summary.total_hosts_analyzed)
            hosts_up = verified.get("hosts_up", host_total)
            open_ports_total = verified.get("total_open_ports", analysis_result.summary.total_open_services)
            svc_desc = ", ".join(verified.get("open_services", [])) or "none"
            cve_desc = ", ".join(cve_ids) or "none"
            misc_desc = ", ".join(misc_rules) or "none"
            report.factual_summary = (
                f"Verified Ground Truth (Phase 2 & Phase 3): Target {analysis_result.target} — "
                f"{hosts_up}/{host_total} host(s) up, {open_ports_total} open port(s) [{svc_desc}]; "
                f"{len(analysis_result.vulnerabilities)} potential CVE finding(s) [{cve_desc}] "
                f"({kev_count} CISA KEV), {len(analysis_result.misconfigurations)} exposure/misconfiguration "
                f"observation(s) [{misc_desc}], and {len(analysis_result.unresolved_services)} unresolved service fingerprint(s). "
                "Exposure observations and CPE matches do not prove exploitability without targeted validation."
            )

            # Ensure recommendations correspond to actual Phase 3 records
            existing_recs = list(dict.fromkeys(r.strip() for r in report.recommended_remediation if r.strip()))
            grounded_recs = [
                m.remediation.strip()
                for m in analysis_result.misconfigurations
                if m.remediation and m.remediation.strip()
            ]
            for rec in grounded_recs:
                if rec not in existing_recs:
                    existing_recs.append(rec)
            report.recommended_remediation = existing_recs
        elif vuln_summary is not None:
            verified.update(
                {
                    "total_vulnerabilities": vuln_summary.total_vulnerabilities,
                    "known_exploited_count": vuln_summary.known_exploited_count,
                    "total_misconfigurations": vuln_summary.total_misconfigurations,
                    "unresolved_services": vuln_summary.unresolved_products_count,
                    "highlighted_cves": list(vuln_summary.highlighted_cves),
                    "highlighted_misconfigurations": list(vuln_summary.highlighted_misconfigurations),
                }
            )

        report.verified_statistics = verified
        report.assessment_limitations = list(
            dict.fromkeys(item.strip() for item in report.assessment_limitations if item.strip())
        )

        # Check every narrative section against verified ground truth
        narrative_fields = [
            ("executive_summary", report.executive_summary),
            ("reconnaissance_summary", report.reconnaissance_summary),
            ("vulnerability_summary", report.vulnerability_summary),
            ("misconfiguration_summary", report.misconfiguration_summary),
            ("risk_prioritization_summary", report.risk_prioritization_summary),
        ]
        for field_name, text in narrative_fields:
            label = f"security report {field_name}"
            self._check_text_cves(text, label, narrative_warnings)
            self._check_text_ips(text, label, narrative_warnings)
            self._check_contradictory_text(text, label, narrative_warnings, has_findings=has_findings)

            if verified:
                actual_misc = verified.get("total_misconfigurations")
                actual_vuln = verified.get("total_vulnerabilities")
                actual_unres = verified.get("unresolved_services")
                if actual_misc is not None and actual_misc > 0 and re.search(
                    r"\b(?:0|no)\s+(?:vulnerabilities\s+or\s+)?misconfigurations\b", text, re.IGNORECASE
                ):
                    narrative_warnings.append(
                        f"Narrative contradiction in {label}: claims 0 misconfigurations while Phase 3 recorded {actual_misc}."
                    )
                if actual_vuln is not None and actual_vuln > 0 and re.search(
                    r"\b(?:0|no)\s+vulnerabilities\b", text, re.IGNORECASE
                ):
                    narrative_warnings.append(
                        f"Narrative contradiction in {label}: claims 0 vulnerabilities while Phase 3 recorded {actual_vuln}."
                    )
                if actual_unres is not None:
                    unres_match = re.search(r"\b(\d+)\s+unresolved\s+service", text, re.IGNORECASE)
                    if unres_match and int(unres_match.group(1)) != actual_unres:
                        narrative_warnings.append(
                            f"Narrative count mismatch in {label}: states {unres_match.group(1)} unresolved service(s), ground truth is {actual_unres}."
                        )

        deduped_narrative_warnings = list(dict.fromkeys(narrative_warnings))
        report.llm_narrative_warnings = deduped_narrative_warnings
        warnings.extend(deduped_narrative_warnings)
        return report, warnings


class BaseSecurityAgent:
    """Base class shared by specialized Phase 4 analytical agents."""

    agent_name: str = "base_agent"

    def __init__(self, llm_client: StructuredLLMProtocol) -> None:
        self.llm_client = llm_client
