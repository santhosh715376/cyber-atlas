"""Risk Assessment Agent preserving Phase 3 baselines while scoring attack paths."""

from app.agents.base_agent import BaseSecurityAgent
from app.agents.prompts.risk_prompts import RISK_SYSTEM_PROMPT, build_risk_user_prompt
from app.models.reasoning import AttackPathCandidate, RiskAssessment, RiskAssessmentList
from app.vulnerability.models import VulnerabilityAnalysisResult


class RiskAgent(BaseSecurityAgent):
    """Prioritizes attack paths and security weaknesses using Phase 3 risk context."""

    agent_name = "risk_agent"

    async def analyze(
        self,
        attack_paths: list[AttackPathCandidate],
        analysis_result: VulnerabilityAnalysisResult,
    ) -> list[RiskAssessment]:
        """Generate prioritized RiskAssessment records while preserving Phase 3 scores."""
        phase3_vuln_scores: dict[str, float] = {
            v.cve_id: v.risk.score
            for v in analysis_result.vulnerabilities
            if v.risk is not None
        }
        phase3_misc_scores: dict[str, float] = {
            m.rule_id: m.risk.score
            for m in analysis_result.misconfigurations
            if m.risk is not None
        }

        top_vulns = sorted(
            analysis_result.vulnerabilities,
            key=lambda v: (v.known_exploited, v.risk.score if v.risk else 0.0),
            reverse=True,
        )[:12]
        payload = {
            "scan_id": analysis_result.scan_id,
            "attack_paths": [p.model_dump() for p in attack_paths],
            "phase3_vulnerabilities": [
                {
                    "cve_id": v.cve_id,
                    "host_ip": v.host_ip,
                    "port": v.port,
                    "cvss": v.cvss.model_dump(),
                    "epss": v.epss.model_dump(),
                    "known_exploited": v.known_exploited,
                    "phase3_risk": v.risk.model_dump() if v.risk else None,
                }
                for v in top_vulns
            ],
            "phase3_misconfigurations": [
                {
                    "rule_id": m.rule_id,
                    "rule_name": m.rule_name,
                    "host_ip": m.host_ip,
                    "port": m.port,
                    "severity": m.severity.value,
                    "phase3_risk": m.risk.model_dump() if m.risk else None,
                }
                for m in analysis_result.misconfigurations
            ],
        }

        result = await self.llm_client.generate_structured(
            system_prompt=RISK_SYSTEM_PROMPT,
            user_prompt=build_risk_user_prompt(payload),
            schema=RiskAssessmentList,
        )

        # Build Phase 3 reference max score per attack path and per host as well
        path_by_id = {p.path_id: p for p in attack_paths}
        phase3_host_scores: dict[str, float] = {}
        for vuln in analysis_result.vulnerabilities:
            if vuln.risk is not None:
                prev = phase3_host_scores.get(vuln.host_ip)
                phase3_host_scores[vuln.host_ip] = max(prev, vuln.risk.score) if prev is not None else vuln.risk.score
        for misc in analysis_result.misconfigurations:
            if misc.risk is not None:
                prev = phase3_host_scores.get(misc.host_ip)
                phase3_host_scores[misc.host_ip] = max(prev, misc.risk.score) if prev is not None else misc.risk.score

        path_phase3_max: dict[str, float] = {}
        for path in attack_paths:
            linked_scores = [
                *[phase3_vuln_scores[c.upper()] for c in path.relevant_cves if c.upper() in phase3_vuln_scores],
                *[phase3_misc_scores[r] for r in path.relevant_misconfigurations if r in phase3_misc_scores],
            ]
            if linked_scores:
                path_phase3_max[path.path_id] = max(linked_scores)
            elif phase3_vuln_scores or phase3_misc_scores:
                path_phase3_max[path.path_id] = max([*phase3_vuln_scores.values(), *phase3_misc_scores.values()])

        # Preserve Phase 3 reference scores and prevent contradictory confidence inflation
        for item in result.assessments:
            if item.phase3_reference_score is None:
                if item.target_id.upper() in phase3_vuln_scores:
                    item.phase3_reference_score = phase3_vuln_scores[item.target_id.upper()]
                elif item.target_id in phase3_misc_scores:
                    item.phase3_reference_score = phase3_misc_scores[item.target_id]
                elif item.target_id in phase3_host_scores:
                    item.phase3_reference_score = phase3_host_scores[item.target_id]
                elif item.target_id in path_phase3_max:
                    item.phase3_reference_score = path_phase3_max[item.target_id]

            matched_path = path_by_id.get(item.target_id)
            if matched_path is not None and matched_path.confidence == "low" and item.relationship_confidence != "low":
                item.relationship_confidence = "low"
            elif item.evidence_quality.strip().lower() in {"low", "untrusted", "poor", "insufficient", "none"}:
                if item.relationship_confidence == "high":
                    item.relationship_confidence = "low"

        return result.assessments
