"""Attack-Path Reasoning Agent for generating evidence-grounded attack-path hypotheses."""

from app.agents.base_agent import BaseSecurityAgent, EvidenceContext, EvidenceGroundingValidator
from app.agents.prompts.attack_path_prompts import (
    ATTACK_PATH_SYSTEM_PROMPT,
    build_attack_path_user_prompt,
)
from app.models.reasoning import (
    AttackPathCandidate,
    AttackPathCandidateList,
    ReconnaissanceSummary,
    VulnerabilitySummary,
)
from app.models.scan import ScanResult
from app.vulnerability.models import VulnerabilityAnalysisResult


class AttackPathAgent(BaseSecurityAgent):
    """Reasons over recon and vulnerability summaries to propose grounded attack-path hypotheses."""

    agent_name = "attack_path_agent"

    async def analyze(
        self,
        recon_summary: ReconnaissanceSummary,
        vuln_summary: VulnerabilitySummary,
        scan_result: ScanResult,
        analysis_result: VulnerabilityAnalysisResult,
        evidence_context: EvidenceContext | None = None,
    ) -> tuple[list[AttackPathCandidate], list[str], list[str]]:
        """Generate and ground-validate potential attack-path candidates."""
        ctx = evidence_context or EvidenceContext.from_datasets(scan_result, analysis_result)
        top_vulns = sorted(
            analysis_result.vulnerabilities,
            key=lambda v: (v.known_exploited, v.risk.score if v.risk else 0.0),
            reverse=True,
        )[:12]

        reasoning_payload = {
            "scan_id": scan_result.scan_id,
            "allowed_host_ips": sorted(ctx.allowed_ips),
            "allowed_cves": sorted(ctx.allowed_cves)[:25],
            "allowed_rule_ids": sorted(ctx.allowed_rules),
            "network_reachability_evidence": "unknown (no inter-host traffic or pivot evidence in Nmap scan)",
            "reconnaissance_summary": recon_summary.model_dump(),
            "vulnerability_summary": vuln_summary.model_dump(),
            "phase3_vulnerabilities": [
                {
                    "host_ip": v.host_ip,
                    "port": v.port,
                    "protocol": v.protocol,
                    "service": v.service,
                    "product": v.product,
                    "version": v.version,
                    "cve_id": v.cve_id,
                    "cvss_score": v.cvss.score,
                    "known_exploited": v.known_exploited,
                    "epss_score": v.epss.score,
                }
                for v in top_vulns
            ],
            "phase3_misconfigurations": [
                {
                    "rule_id": m.rule_id,
                    "rule_name": m.rule_name,
                    "host_ip": m.host_ip,
                    "port": m.port,
                    "protocol": m.protocol,
                    "severity": m.severity.value,
                    "validation_requirements": m.validation_requirements,
                }
                for m in analysis_result.misconfigurations
            ],
        }

        result = await self.llm_client.generate_structured(
            system_prompt=ATTACK_PATH_SYSTEM_PROMPT,
            user_prompt=build_attack_path_user_prompt(reasoning_payload),
            schema=AttackPathCandidateList,
        )

        validated_paths, warnings = EvidenceGroundingValidator(ctx).validate_attack_paths(
            result.attack_paths
        )
        return validated_paths, result.reasoning_limitations, warnings
