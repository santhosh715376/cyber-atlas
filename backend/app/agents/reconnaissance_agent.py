"""Reconnaissance Agent for summarizing Phase 2 Nmap scan discoveries."""

from app.agents.base_agent import BaseSecurityAgent, EvidenceContext, EvidenceGroundingValidator
from app.agents.prompts.reconnaissance_prompts import (
    RECONNAISSANCE_SYSTEM_PROMPT,
    build_reconnaissance_user_prompt,
)
from app.models.reasoning import ReconnaissanceSummary
from app.models.scan import ScanResult


class ReconnaissanceAgent(BaseSecurityAgent):
    """Analyzes Phase 2 scan JSON and produces a grounded ReconnaissanceSummary."""

    agent_name = "reconnaissance_agent"

    async def analyze(
        self,
        scan_result: ScanResult,
        evidence_context: EvidenceContext | None = None,
    ) -> tuple[ReconnaissanceSummary, list[str]]:
        """Summarize discovered hosts, open ports, and service fingerprints."""
        payload = {
            "scan_id": scan_result.scan_id,
            "target": scan_result.target,
            "summary": scan_result.summary.model_dump(),
            "hosts": [
                {
                    "ip_address": h.ip_address,
                    "hostname": h.hostname,
                    "status": h.status,
                    "reason": h.reason,
                    "open_ports": [
                        {
                            "port": p.port,
                            "protocol": p.protocol,
                            "service": p.service,
                            "product": p.product,
                            "version": p.version,
                            "extrainfo": p.extrainfo,
                        }
                        for p in h.open_ports
                    ],
                }
                for h in scan_result.hosts
            ],
        }

        summary = await self.llm_client.generate_structured(
            system_prompt=RECONNAISSANCE_SYSTEM_PROMPT,
            user_prompt=build_reconnaissance_user_prompt(payload),
            schema=ReconnaissanceSummary,
        )

        if evidence_context is not None:
            return EvidenceGroundingValidator(evidence_context).validate_recon_summary(
                summary, scan_result=scan_result
            )
        return summary, []
