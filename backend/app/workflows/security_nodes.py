"""LangGraph node implementations for Phase 4 multi-agent security reasoning."""

from datetime import datetime, timezone
from typing import Any

from app.agents.attack_path_agent import AttackPathAgent
from app.agents.base_agent import (
    AgentExecutionError,
    EvidenceContext,
    EvidenceGroundingValidator,
    InvalidLLMOutputError,
    OllamaModelMissingError,
    OllamaUnavailableError,
)
from app.agents.reconnaissance_agent import ReconnaissanceAgent
from app.agents.report_agent import ReportAgent
from app.agents.risk_agent import RiskAgent
from app.agents.vulnerability_agent import VulnerabilityAgent
from app.models.reasoning import (
    AttackPathCandidate,
    ReconnaissanceSummary,
    RiskAssessment,
    VulnerabilitySummary,
)
from app.models.scan import ScanResult
from app.services.scan_storage import InvalidScanIdError, ScanNotFoundError, ScanStorage, ScanStorageError
from app.vulnerability.analysis_service import AnalysisStorage
from app.vulnerability.exceptions import AnalysisNotFoundError, AnalysisStorageError
from app.vulnerability.models import VulnerabilityAnalysisResult
from app.workflows.security_state import SecurityState
from app.workflows.workflow_config import WorkflowConfig


def _classify_agent_error(exc: Exception) -> str:
    if isinstance(exc, OllamaUnavailableError):
        return "ollama_unavailable"
    if isinstance(exc, OllamaModelMissingError):
        return "model_missing"
    if isinstance(exc, InvalidLLMOutputError):
        return "invalid_llm_output"
    return "agent_error"


class SecurityWorkflowNodes:
    """Encapsulates all 7 LangGraph nodes with dependency-injected storage and agents."""

    def __init__(
        self,
        config: WorkflowConfig,
        scan_storage: ScanStorage,
        analysis_storage: AnalysisStorage,
        recon_agent: ReconnaissanceAgent,
        vuln_agent: VulnerabilityAgent,
        attack_path_agent: AttackPathAgent,
        risk_agent: RiskAgent,
        report_agent: ReportAgent,
    ) -> None:
        self.config = config
        self.scan_storage = scan_storage
        self.analysis_storage = analysis_storage
        self.recon_agent = recon_agent
        self.vuln_agent = vuln_agent
        self.attack_path_agent = attack_path_agent
        self.risk_agent = risk_agent
        self.report_agent = report_agent

    async def load_security_context(self, state: SecurityState) -> dict[str, Any]:
        """Node 1: Load and validate Phase 2 scan JSON and Phase 3 analysis JSON."""
        scan_id = state["scan_id"]
        started_at = datetime.now(timezone.utc).isoformat()
        metadata: dict[str, Any] = {
            "started_at": started_at,
            "model": self.config.ollama_model,
            "base_url": self.config.ollama_base_url,
            "stage_statuses": {},
        }

        try:
            canonical_id = ScanStorage.validate_scan_id(scan_id)
        except InvalidScanIdError as exc:
            return {
                "scan_data": None,
                "vulnerability_data": None,
                "errors": [str(exc)],
                "execution_status": "failed",
                "execution_metadata": {
                    **metadata,
                    "failure_reason": "invalid_scan_id",
                    "stage_statuses": {"load_security_context": "failed"},
                },
            }

        try:
            scan_result = self.scan_storage.get_scan(canonical_id)
        except ScanNotFoundError as exc:
            return {
                "scan_id": canonical_id,
                "scan_data": None,
                "vulnerability_data": None,
                "errors": [str(exc)],
                "execution_status": "failed",
                "execution_metadata": {
                    **metadata,
                    "failure_reason": "missing_scan",
                    "stage_statuses": {"load_security_context": "failed"},
                },
            }
        except ScanStorageError as exc:
            return {
                "scan_id": canonical_id,
                "scan_data": None,
                "vulnerability_data": None,
                "errors": [str(exc)],
                "execution_status": "failed",
                "execution_metadata": {
                    **metadata,
                    "failure_reason": "scan_storage_error",
                    "stage_statuses": {"load_security_context": "failed"},
                },
            }

        try:
            analysis_result = self.analysis_storage.get_analysis(canonical_id)
        except AnalysisNotFoundError as exc:
            return {
                "scan_id": canonical_id,
                "scan_data": scan_result.model_dump(),
                "vulnerability_data": None,
                "errors": [str(exc)],
                "execution_status": "failed",
                "execution_metadata": {
                    **metadata,
                    "failure_reason": "missing_analysis",
                    "stage_statuses": {"load_security_context": "failed"},
                },
            }
        except AnalysisStorageError as exc:
            return {
                "scan_id": canonical_id,
                "scan_data": scan_result.model_dump(),
                "vulnerability_data": None,
                "errors": [str(exc)],
                "execution_status": "failed",
                "execution_metadata": {
                    **metadata,
                    "failure_reason": "analysis_storage_error",
                    "stage_statuses": {"load_security_context": "failed"},
                },
            }

        metadata["empty_scan"] = len(scan_result.hosts) == 0
        metadata["stage_statuses"] = {"load_security_context": "completed"}

        return {
            "scan_id": canonical_id,
            "scan_data": scan_result.model_dump(),
            "vulnerability_data": analysis_result.model_dump(),
            "execution_metadata": metadata,
        }

    async def reconnaissance_analysis(self, state: SecurityState) -> dict[str, Any]:
        """Node 2: Summarize Phase 2 reconnaissance findings via ReconnaissanceAgent."""
        scan_raw = state.get("scan_data")
        vuln_raw = state.get("vulnerability_data")
        if not scan_raw or not vuln_raw:
            return {
                "reconnaissance_summary": None,
                "execution_metadata": {"stage_statuses": {"reconnaissance_analysis": "skipped"}},
            }

        scan_result = ScanResult.model_validate(scan_raw)
        analysis_result = VulnerabilityAnalysisResult.model_validate(vuln_raw)
        ctx = EvidenceContext.from_datasets(scan_result, analysis_result)

        try:
            summary, warnings = await self.recon_agent.analyze(scan_result, evidence_context=ctx)
            return {
                "reconnaissance_summary": summary.model_dump(),
                "validation_warnings": warnings,
                "execution_metadata": {"stage_statuses": {"reconnaissance_analysis": "completed"}},
            }
        except AgentExecutionError as exc:
            err_kind = _classify_agent_error(exc)
            return {
                "reconnaissance_summary": None,
                "errors": [f"reconnaissance_analysis ({err_kind}): {exc}"],
                "execution_metadata": {
                    "error_types": [err_kind],
                    "stage_statuses": {"reconnaissance_analysis": "failed"},
                },
            }

    async def vulnerability_analysis(self, state: SecurityState) -> dict[str, Any]:
        """Node 3: Summarize Phase 3 vulnerability intelligence via VulnerabilityAgent."""
        scan_raw = state.get("scan_data")
        vuln_raw = state.get("vulnerability_data")
        if not scan_raw or not vuln_raw:
            return {
                "vulnerability_summary": None,
                "execution_metadata": {"stage_statuses": {"vulnerability_analysis": "skipped"}},
            }

        scan_result = ScanResult.model_validate(scan_raw)
        analysis_result = VulnerabilityAnalysisResult.model_validate(vuln_raw)
        ctx = EvidenceContext.from_datasets(scan_result, analysis_result)

        try:
            summary, warnings = await self.vuln_agent.analyze(
                analysis_result, evidence_context=ctx
            )
            return {
                "vulnerability_summary": summary.model_dump(),
                "validation_warnings": warnings,
                "execution_metadata": {"stage_statuses": {"vulnerability_analysis": "completed"}},
            }
        except AgentExecutionError as exc:
            err_kind = _classify_agent_error(exc)
            return {
                "vulnerability_summary": None,
                "errors": [f"vulnerability_analysis ({err_kind}): {exc}"],
                "execution_metadata": {
                    "error_types": [err_kind],
                    "stage_statuses": {"vulnerability_analysis": "failed"},
                },
            }

    async def attack_path_reasoning(self, state: SecurityState) -> dict[str, Any]:
        """Node 4: Reason over recon & vulnerability summaries to propose attack-path hypotheses."""
        recon_raw = state.get("reconnaissance_summary")
        vuln_summary_raw = state.get("vulnerability_summary")
        scan_raw = state.get("scan_data")
        analysis_raw = state.get("vulnerability_data")

        if not recon_raw or not vuln_summary_raw or not scan_raw or not analysis_raw:
            return {
                "attack_path_candidates": [],
                "errors": ["attack_path_reasoning: skipped due to missing upstream summaries."],
                "execution_metadata": {"stage_statuses": {"attack_path_reasoning": "skipped"}},
            }

        recon_summary = ReconnaissanceSummary.model_validate(recon_raw)
        vuln_summary = VulnerabilitySummary.model_validate(vuln_summary_raw)
        scan_result = ScanResult.model_validate(scan_raw)
        analysis_result = VulnerabilityAnalysisResult.model_validate(analysis_raw)
        ctx = EvidenceContext.from_datasets(scan_result, analysis_result)

        try:
            paths, limitations, warnings = await self.attack_path_agent.analyze(
                recon_summary=recon_summary,
                vuln_summary=vuln_summary,
                scan_result=scan_result,
                analysis_result=analysis_result,
                evidence_context=ctx,
            )
            return {
                "attack_path_candidates": [p.model_dump() for p in paths],
                "validation_warnings": warnings,
                "execution_metadata": {
                    "reasoning_limitations": limitations,
                    "stage_statuses": {"attack_path_reasoning": "completed"},
                },
            }
        except AgentExecutionError as exc:
            err_kind = _classify_agent_error(exc)
            return {
                "attack_path_candidates": [],
                "errors": [f"attack_path_reasoning ({err_kind}): {exc}"],
                "execution_metadata": {
                    "error_types": [err_kind],
                    "stage_statuses": {"attack_path_reasoning": "failed"},
                },
            }

    async def risk_assessment(self, state: SecurityState) -> dict[str, Any]:
        """Node 5: Prioritize attack-path candidates and findings via RiskAgent."""
        analysis_raw = state.get("vulnerability_data")
        recon_raw = state.get("reconnaissance_summary")
        vuln_summary_raw = state.get("vulnerability_summary")
        if not analysis_raw or not recon_raw or not vuln_summary_raw:
            return {
                "risk_assessments": [],
                "errors": ["risk_assessment: skipped due to missing upstream analysis context."],
                "execution_metadata": {"stage_statuses": {"risk_assessment": "skipped"}},
            }

        scan_raw = state.get("scan_data")
        scan_result = ScanResult.model_validate(scan_raw) if scan_raw else None
        analysis_result = VulnerabilityAnalysisResult.model_validate(analysis_raw)
        paths = [
            AttackPathCandidate.model_validate(item)
            for item in state.get("attack_path_candidates", [])
        ]

        try:
            assessments = await self.risk_agent.analyze(paths, analysis_result)
            warnings: list[str] = []
            if scan_result is not None:
                ctx = EvidenceContext.from_datasets(scan_result, analysis_result)
                assessments, warnings = EvidenceGroundingValidator(ctx).validate_risk_assessments(
                    assessments, paths
                )
            return {
                "risk_assessments": [a.model_dump() for a in assessments],
                "validation_warnings": warnings,
                "execution_metadata": {"stage_statuses": {"risk_assessment": "completed"}},
            }
        except AgentExecutionError as exc:
            err_kind = _classify_agent_error(exc)
            return {
                "risk_assessments": [],
                "errors": [f"risk_assessment ({err_kind}): {exc}"],
                "execution_metadata": {
                    "error_types": [err_kind],
                    "stage_statuses": {"risk_assessment": "failed"},
                },
            }

    async def report_generation(self, state: SecurityState) -> dict[str, Any]:
        """Node 6: Synthesize SecurityReport from upstream outputs via ReportAgent."""
        recon_raw = state.get("reconnaissance_summary")
        vuln_summary_raw = state.get("vulnerability_summary")
        scan_raw = state.get("scan_data")
        analysis_raw = state.get("vulnerability_data")

        if not recon_raw or not vuln_summary_raw or not scan_raw or not analysis_raw:
            return {
                "security_report": None,
                "errors": ["report_generation: skipped due to missing upstream summaries."],
                "execution_metadata": {"stage_statuses": {"report_generation": "skipped"}},
            }

        scan_result = ScanResult.model_validate(scan_raw)
        analysis_result = VulnerabilityAnalysisResult.model_validate(analysis_raw)
        ctx = EvidenceContext.from_datasets(scan_result, analysis_result)
        recon_summary = ReconnaissanceSummary.model_validate(recon_raw)
        vuln_summary = VulnerabilitySummary.model_validate(vuln_summary_raw)
        paths = [
            AttackPathCandidate.model_validate(item)
            for item in state.get("attack_path_candidates", [])
        ]
        risks = [
            RiskAssessment.model_validate(item)
            for item in state.get("risk_assessments", [])
        ]

        try:
            report, warnings = await self.report_agent.generate(
                scan_id=scan_result.scan_id,
                target=scan_result.target,
                recon_summary=recon_summary,
                vuln_summary=vuln_summary,
                attack_paths=paths,
                risk_assessments=risks,
                evidence_context=ctx,
                scan_result=scan_result,
                analysis_result=analysis_result,
            )
            return {
                "security_report": report.model_dump(),
                "validation_warnings": warnings,
                "execution_metadata": {"stage_statuses": {"report_generation": "completed"}},
            }
        except AgentExecutionError as exc:
            err_kind = _classify_agent_error(exc)
            return {
                "security_report": None,
                "errors": [f"report_generation ({err_kind}): {exc}"],
                "execution_metadata": {
                    "error_types": [err_kind],
                    "stage_statuses": {"report_generation": "failed"},
                },
            }

    async def finalize_execution(self, state: SecurityState) -> dict[str, Any]:
        """Node 7: Compute final execution status and completion timestamp."""
        meta = state.get("execution_metadata", {})
        stages: dict[str, str] = meta.get("stage_statuses", {})
        errors = state.get("errors", [])

        agent_stages = [
            "reconnaissance_analysis",
            "vulnerability_analysis",
            "attack_path_reasoning",
            "risk_assessment",
            "report_generation",
        ]
        completed_agents = sum(1 for name in agent_stages if stages.get(name) == "completed")

        if not state.get("scan_data") or not state.get("vulnerability_data") or completed_agents == 0:
            status = "failed"
        elif errors or any(stages.get(name) in {"failed", "skipped"} for name in agent_stages):
            status = "partial"
        else:
            status = "completed"

        return {
            "execution_status": status,
            "execution_metadata": {
                "completed_at": datetime.now(timezone.utc).isoformat(),
                "completed_agent_stages": completed_agents,
                "total_agent_stages": len(agent_stages),
            },
        }
