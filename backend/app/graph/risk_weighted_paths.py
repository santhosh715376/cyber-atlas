"""Deterministic risk-weighted path prioritization using Phase 3 and graph evidence."""

from app.graph.graph_models import AnalyzedAttackPath, RiskWeightedPathResult
from app.vulnerability.models import VulnerabilityAnalysisResult

_CONFIDENCE_BONUS: dict[str, float] = {
    "high": 6.0,
    "medium": 3.5,
    "low": 1.0,
}

_UNGROUNDED_HYPOTHESIS_CAP = 42.0


def _categorize_score(score: float) -> str:
    if score >= 80.0:
        return "Critical"
    if score >= 60.0:
        return "High"
    if score >= 35.0:
        return "Medium"
    if score >= 15.0:
        return "Low"
    return "Informational"


class RiskWeightedPathAnalyzer:
    """Computes deterministic, explainable path priority scores without altering Phase 3 scores."""

    def score_path(
        self,
        path: AnalyzedAttackPath,
        analysis_result: VulnerabilityAnalysisResult,
    ) -> RiskWeightedPathResult:
        """Calculate deterministic prioritization score separating severity, EPSS, and confidence."""
        vuln_by_cve = {v.cve_id.upper(): v for v in analysis_result.vulnerabilities}
        misc_by_rule = {m.rule_id: m for m in analysis_result.misconfigurations}

        cvss_scores: list[float] = []
        epss_scores: list[float] = []
        phase3_scores: list[float] = []
        kev_count = 0

        for cve in path.relevant_cves:
            finding = vuln_by_cve.get(cve.upper())
            if finding is None:
                continue
            if finding.cvss.score is not None:
                cvss_scores.append(finding.cvss.score)
            if finding.epss.score is not None:
                epss_scores.append(finding.epss.score)
            if finding.known_exploited:
                kev_count += 1
            if finding.risk is not None:
                phase3_scores.append(finding.risk.score)

        for rule_id in path.relevant_misconfigurations:
            misc = misc_by_rule.get(rule_id)
            if misc is not None and misc.risk is not None:
                phase3_scores.append(misc.risk.score)

        cvss_max = max(cvss_scores) if cvss_scores else None
        epss_max = max(epss_scores) if epss_scores else None
        phase3_max = max(phase3_scores) if phase3_scores else None

        # Derive separated evidence confidence & relationship confidence
        if not path.supporting_evidence:
            evidence_conf = "low"
        elif path.evidence_confidence in {"high", "medium"}:
            evidence_conf = path.evidence_confidence
        else:
            evidence_conf = "high" if (len(path.supporting_evidence) >= 2 and path.continuity_valid) else "medium"

        if not path.resolved_relationship_ids and not path.supporting_evidence:
            relationship_conf = "low"
        elif path.resolved_relationship_ids:
            relationship_conf = path.relationship_confidence
        else:
            relationship_conf = path.confidence if path.confidence in {"high", "medium", "low"} else "low"

        # 1. Vulnerability severity component (max 35 pts; fallback to misconfiguration Phase 3 score)
        if cvss_max is not None:
            severity_pts = (cvss_max / 10.0) * 35.0
        elif phase3_max is not None:
            severity_pts = (phase3_max / 100.0) * 30.0
        else:
            severity_pts = 5.0

        # 2. EPSS exploitation probability component (max 20 pts)
        epss_pts = (epss_max * 20.0) if epss_max is not None else 0.0

        # 3. CISA KEV active-exploitation evidence component (25 pts)
        kev_pts = 25.0 if kev_count > 0 else 0.0

        # 4. Separated evidence & relationship confidence components (max 20 pts) minus penalties
        evidence_pts = min(8.0, len(path.supporting_evidence) * 4.0)
        ev_conf_pts = _CONFIDENCE_BONUS.get(evidence_conf, 1.0)
        rel_conf_pts = _CONFIDENCE_BONUS.get(relationship_conf, 1.0)
        assumption_penalty = min(15.0, len(path.assumptions) * 3.0)
        missing_evidence_penalty = min(10.0, len(path.missing_evidence) * 2.5)
        continuity_penalty = 0.0 if path.continuity_valid else 5.0

        raw_score = (
            severity_pts
            + epss_pts
            + kev_pts
            + evidence_pts
            + ev_conf_pts
            + rel_conf_pts
            - assumption_penalty
            - missing_evidence_penalty
            - continuity_penalty
        )
        bounded_score = round(min(100.0, max(0.0, raw_score)), 2)

        # Ensure weakly supported hypothetical paths cannot rank equal to evidence-supported paths
        weakly_supported = path.is_hypothesis and (
            len(path.supporting_evidence) == 0
            or (evidence_conf == "low" and relationship_conf == "low")
        )
        cap_applied = False
        if weakly_supported:
            adjusted = round(min(_UNGROUNDED_HYPOTHESIS_CAP, bounded_score * 0.55), 2)
            if adjusted < bounded_score:
                cap_applied = True
            bounded_score = adjusted

        risk_category = _categorize_score(bounded_score)

        explanation_parts = [
            f"CVSS max={cvss_max if cvss_max is not None else 'N/A'} (+{severity_pts:.1f})",
            f"EPSS max={f'{epss_max:.4f}' if epss_max is not None else 'N/A'} (+{epss_pts:.1f})",
            f"CISA KEV count={kev_count} (+{kev_pts:.1f})",
            f"Phase 3 ref max={phase3_max if phase3_max is not None else 'N/A'}",
            f"evidence_confidence={evidence_conf} (+{ev_conf_pts:.1f})",
            f"relationship_confidence={relationship_conf} (+{rel_conf_pts:.1f})",
            f"evidence_count={len(path.supporting_evidence)} (+{evidence_pts:.1f})",
            f"assumptions={len(path.assumptions)} (-{assumption_penalty:.1f})",
        ]
        if cap_applied:
            explanation_parts.append(
                f"ungrounded hypothetical cap applied (<= {_UNGROUNDED_HYPOTHESIS_CAP:.0f})"
            )
        explanation_parts.append(
            "Note: Priority score reflects triage urgency only, not exploitation probability; "
            "a low score does not prove the asset is safe or non-exploitable."
        )

        return RiskWeightedPathResult(
            path_id=path.path_id,
            title=path.title,
            path_risk_score=bounded_score,
            risk_category=risk_category,
            path_length=path.path_length,
            supporting_evidence_count=len(path.supporting_evidence),
            confidence=path.confidence,
            evidence_confidence=evidence_conf,
            relationship_confidence=relationship_conf,
            phase3_reference_max_score=phase3_max,
            cvss_max_score=cvss_max,
            epss_max_score=epss_max,
            kev_count=kev_count,
            assumption_count=len(path.assumptions),
            prioritization_explanation="; ".join(explanation_parts),
        )

    def prioritize(
        self,
        paths: list[AnalyzedAttackPath],
        analysis_result: VulnerabilityAnalysisResult,
    ) -> list[RiskWeightedPathResult]:
        """Score and sort analyzed attack paths highest priority first."""
        scored = [self.score_path(path, analysis_result) for path in paths]
        scored.sort(key=lambda item: item.path_risk_score, reverse=True)
        return scored
