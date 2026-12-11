"""LangGraph StateGraph assembly and execution wrapper for Phase 4 reasoning."""

from collections.abc import Awaitable, Callable
from typing import Any

from langgraph.graph import END, START, StateGraph

from app.agents.attack_path_agent import AttackPathAgent
from app.agents.base_agent import OllamaStructuredClient, StructuredLLMProtocol
from app.agents.reconnaissance_agent import ReconnaissanceAgent
from app.agents.report_agent import ReportAgent
from app.agents.risk_agent import RiskAgent
from app.agents.vulnerability_agent import VulnerabilityAgent
from app.config import Settings
from app.services.scan_storage import ScanStorage
from app.vulnerability.analysis_service import AnalysisStorage
from app.workflows.security_nodes import SecurityWorkflowNodes
from app.workflows.security_state import SecurityState, _merge_dicts
from app.workflows.workflow_config import WorkflowConfig


def _route_after_context(state: SecurityState) -> list[str] | str:
    """Fan out to parallel recon & vulnerability analysis when inputs exist, else finalize."""
    if not state.get("scan_data") or not state.get("vulnerability_data"):
        return "finalize_execution"
    return ["reconnaissance_analysis", "vulnerability_analysis"]


class SecurityWorkflow:
    """Compiles and runs the typed LangGraph StateGraph for multi-agent security reasoning."""

    def __init__(
        self,
        config: WorkflowConfig,
        scan_storage: ScanStorage,
        analysis_storage: AnalysisStorage,
        llm_client: StructuredLLMProtocol,
    ) -> None:
        self.config = config
        self.llm_client = llm_client
        self.nodes = SecurityWorkflowNodes(
            config=config,
            scan_storage=scan_storage,
            analysis_storage=analysis_storage,
            recon_agent=ReconnaissanceAgent(llm_client),
            vuln_agent=VulnerabilityAgent(llm_client),
            attack_path_agent=AttackPathAgent(llm_client),
            risk_agent=RiskAgent(llm_client),
            report_agent=ReportAgent(llm_client),
        )
        self.graph = self._compile_graph()

    @classmethod
    def from_settings(
        cls,
        settings: Settings,
        llm_client: StructuredLLMProtocol | None = None,
    ) -> "SecurityWorkflow":
        """Build a SecurityWorkflow wired from application Settings."""
        client = llm_client or OllamaStructuredClient.from_settings(settings)
        return cls(
            config=WorkflowConfig.from_settings(settings),
            scan_storage=ScanStorage(scans_dir=settings.SCANS_DIR),
            analysis_storage=AnalysisStorage(analyses_dir=settings.ANALYSES_DIR),
            llm_client=client,
        )

    def _compile_graph(self) -> Any:
        builder = StateGraph(SecurityState)

        builder.add_node("load_security_context", self.nodes.load_security_context)
        builder.add_node("reconnaissance_analysis", self.nodes.reconnaissance_analysis)
        builder.add_node("vulnerability_analysis", self.nodes.vulnerability_analysis)
        builder.add_node("attack_path_reasoning", self.nodes.attack_path_reasoning)
        builder.add_node("risk_assessment", self.nodes.risk_assessment)
        builder.add_node("report_generation", self.nodes.report_generation)
        builder.add_node("finalize_execution", self.nodes.finalize_execution)

        builder.add_edge(START, "load_security_context")
        builder.add_conditional_edges(
            "load_security_context",
            _route_after_context,
            {
                "reconnaissance_analysis": "reconnaissance_analysis",
                "vulnerability_analysis": "vulnerability_analysis",
                "finalize_execution": "finalize_execution",
            },
        )
        builder.add_edge("reconnaissance_analysis", "attack_path_reasoning")
        builder.add_edge("vulnerability_analysis", "attack_path_reasoning")
        builder.add_edge("attack_path_reasoning", "risk_assessment")
        builder.add_edge("risk_assessment", "report_generation")
        builder.add_edge("report_generation", "finalize_execution")
        builder.add_edge("finalize_execution", END)

        return builder.compile()

    @staticmethod
    def _build_initial_state(scan_id: str) -> SecurityState:
        return {
            "scan_id": scan_id,
            "scan_data": None,
            "vulnerability_data": None,
            "reconnaissance_summary": None,
            "vulnerability_summary": None,
            "attack_path_candidates": [],
            "risk_assessments": [],
            "security_report": None,
            "validation_warnings": [],
            "errors": [],
            "execution_status": "running",
            "execution_metadata": {},
        }

    @staticmethod
    def _apply_node_update(state: SecurityState, update: dict[str, Any]) -> SecurityState:
        merged: SecurityState = dict(state)
        for key, value in update.items():
            if key in {"validation_warnings", "errors"} and isinstance(value, list):
                merged[key] = [*merged.get(key, []), *value]  # type: ignore[literal-required]
            elif key == "execution_metadata" and isinstance(value, dict):
                merged[key] = _merge_dicts(merged.get("execution_metadata", {}), value)
            else:
                merged[key] = value  # type: ignore[literal-required]
        return merged

    async def run(self, scan_id: str) -> SecurityState:
        """Execute the compiled LangGraph workflow for the given scan_id."""
        return await self.graph.ainvoke(self._build_initial_state(scan_id))

    async def run_with_progress(
        self,
        scan_id: str,
        on_stage_update: Callable[[str, SecurityState], Awaitable[None] | None] | None = None,
    ) -> SecurityState:
        """Execute the LangGraph workflow while streaming node completion progress."""
        if on_stage_update is None:
            return await self.run(scan_id)

        state = self._build_initial_state(scan_id)
        async for chunk in self.graph.astream(state, stream_mode="updates"):
            if not isinstance(chunk, dict):
                continue
            for node_name, node_update in chunk.items():
                if isinstance(node_update, dict):
                    state = self._apply_node_update(state, node_update)
                    res = on_stage_update(str(node_name), state)
                    if res is not None:
                        await res
        return state
