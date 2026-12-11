"""Security Report Agent for synthesizing structured executive and technical reports."""

from app.agents.base_agent import BaseSecurityAgent, EvidenceContext, EvidenceGroundingValidator
from app.agents.prompts.report_prompts import REPORT_SYSTEM_PROMPT, build_report_user_prompt
from app.models.reasoning import (
    AttackPathCandidate,
    ReconnaissanceSummary,
    RiskAssessment,
    SecurityReport,
    VulnerabilitySummary,
)


from app.models.scan import ScanResult
from app.vulnerability.models import VulnerabilityAnalysisResult


class ReportAgent(BaseSecurityAgent):
    """Synthesizes upstream agent findings into an executive and technical SecurityReport."""

    agent_name = "report_agent"

    async def generate(
        self,
        scan_id: str,
        target: str,
        recon_summary: ReconnaissanceSummary,
        vuln_summary: VulnerabilitySummary,
        attack_paths: list[AttackPathCandidate],
        risk_assessments: list[RiskAssessment],
        evidence_context: EvidenceContext | None = None,
        scan_result: ScanResult | None = None,
        analysis_result: VulnerabilityAnalysisResult | None = None,
    ) -> tuple[SecurityReport, list[str]]:
        """Generate a validated SecurityReport with deterministic Phase 2/3 ground truth."""
        payload = {
            "scan_id": scan_id,
            "target": target,
            "reconnaissance_summary": recon_summary.model_dump(),
            "vulnerability_summary": vuln_summary.model_dump(),
            "attack_path_candidates": [p.model_dump() for p in attack_paths],
            "risk_assessments": [r.model_dump() for r in risk_assessments],
        }

        report = await self.llm_client.generate_structured(
            system_prompt=REPORT_SYSTEM_PROMPT,
            user_prompt=build_report_user_prompt(payload),
            schema=SecurityReport,
        )

        if evidence_context is not None:
            return EvidenceGroundingValidator(evidence_context).validate_report(
                report,
                scan_result=scan_result,
                analysis_result=analysis_result,
                recon_summary=recon_summary,
                vuln_summary=vuln_summary,
            )
        return report, []
