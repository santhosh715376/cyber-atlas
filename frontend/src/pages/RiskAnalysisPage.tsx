import { useAnalysisDetail, useGraphPaths, useReasoningDetail } from "../hooks/useAtlasQueries";
import { useAtlasStore } from "../store/useAtlasStore";

export function RiskAnalysisPage() {
  const activeScanId = useAtlasStore((s) => s.activeScanId);
  const { data: analysis } = useAnalysisDetail(activeScanId);
  const { data: reasoning } = useReasoningDetail(activeScanId);
  const { data: graphPaths } = useGraphPaths(activeScanId);

  return (
    <div style={{ display: "flex", flexDirection: "column", gap: "28px" }}>
      <header>
        <div className="ed-kicker">06 // RISK ANALYSIS · MULTI-DIMENSIONAL PRIORITIZATION</div>
        <h1 className="ed-h1">Severity, Exploitation Probability & Path Priority</h1>
        <p style={{ color: "var(--ink-secondary)", maxWidth: "66ch", marginTop: "6px" }}>
          CVSS measures vulnerability severity, EPSS estimates exploitation probability in the wild,
          CISA KEV captures observed exploitation, and Phase 5 path scores reflect remediation
          triage urgency—never probability of compromise.
        </p>
        <hr className="ed-rule-strong" style={{ marginTop: "16px" }} />
      </header>

      {!activeScanId && <div className="ed-panel">Select an active scan to inspect risk metrics.</div>}

      {/* Phase 5 Risk-Weighted Path Prioritization */}
      <section style={{ display: "flex", flexDirection: "column", gap: "14px" }}>
        <div className="ed-kicker">RISK-WEIGHTED ATTACK-PATH SEQUENCES</div>
        {!graphPaths?.prioritized_paths.length ? (
          <div className="ed-panel">
            No Phase 5 risk-weighted paths available yet. Build the knowledge graph in{" "}
            <strong>05 / Attack Paths</strong>.
          </div>
        ) : (
          <div style={{ display: "flex", flexDirection: "column", gap: "12px" }}>
            {graphPaths.prioritized_paths.map((item) => (
              <div key={item.path_id} className="ed-panel" style={{ display: "flex", flexDirection: "column", gap: "10px" }}>
                <div style={{ display: "flex", justifyContent: "space-between", alignItems: "baseline", gap: "12px", flexWrap: "wrap" }}>
                  <div>
                    <span className="mono" style={{ fontWeight: 600 }}>{item.path_id}</span> —{" "}
                    <strong>{item.title}</strong>
                  </div>
                  <div style={{ display: "flex", gap: "8px", alignItems: "center" }}>
                    <span className={`ca-tag ${item.risk_category === "Critical" ? "ca-tag--critical" : "ca-tag--selected"}`}>
                      {item.risk_category.toUpperCase()}
                    </span>
                    <span className="mono tabular" style={{ fontSize: "24px", fontWeight: 600 }}>
                      {item.path_risk_score}
                    </span>
                  </div>
                </div>

                {/* Horizontal analytical bar */}
                <div style={{ height: "8px", background: "var(--bg-inset)" }}>
                  <div
                    style={{
                      height: "100%",
                      width: `${Math.min(100, item.path_risk_score)}%`,
                      background:
                        item.risk_category === "Critical"
                          ? "var(--ca-vermilion)"
                          : "var(--ca-ultramarine)",
                    }}
                  />
                </div>

                <div className="mono" style={{ fontSize: "11px", display: "flex", gap: "16px", flexWrap: "wrap", color: "var(--ink-secondary)" }}>
                  <span>PHASE3 REF MAX: {item.phase3_reference_max_score ?? "N/A"}</span>
                  <span>CVSS MAX: {item.cvss_max_score ?? "N/A"}</span>
                  <span>EPSS MAX: {item.epss_max_score !== null ? `${(item.epss_max_score * 100).toFixed(2)}%` : "N/A"}</span>
                  <span>KEV COUNT: {item.kev_count}</span>
                  <span>ASSUMPTIONS: {item.assumption_count}</span>
                  <span>EVIDENCE CONF: {(item.evidence_confidence ?? item.confidence).toUpperCase()}</span>
                  <span>REL CONF: {(item.relationship_confidence ?? item.confidence).toUpperCase()}</span>
                  <span>PATH CONF: {item.confidence.toUpperCase()}</span>
                </div>
                <p style={{ fontSize: "12px", color: "var(--ink-tertiary)" }}>
                  {item.prioritization_explanation}
                </p>
              </div>
            ))}
          </div>
        )}
      </section>

      {/* Phase 3 & Phase 4 Findings Breakdown */}
      {analysis && (
        <section style={{ display: "grid", gridTemplateColumns: "repeat(auto-fit, minmax(300px, 1fr))", gap: "20px" }}>
          <div className="ed-panel">
            <div className="ed-kicker">PHASE 3 CVE RISK RANKING ({analysis.vulnerabilities.length})</div>
            <div style={{ display: "flex", flexDirection: "column", gap: "10px", marginTop: "12px" }}>
              {analysis.vulnerabilities.map((v) => (
                <div key={v.finding_id} style={{ borderBottom: "1px solid var(--rule-hairline)", paddingBottom: "8px" }}>
                  <div style={{ display: "flex", justifyContent: "space-between" }}>
                    <span className="mono" style={{ fontWeight: 600 }}>{v.cve_id}</span>
                    <span className="mono tabular">{v.risk?.score ?? "N/A"}/100</span>
                  </div>
                  <div className="mono" style={{ fontSize: "11px", color: "var(--ink-tertiary)" }}>
                    CVSS {v.cvss.score ?? "N/A"} · EPSS {v.epss.score ?? "N/A"} · KEV {String(v.known_exploited)}
                  </div>
                </div>
              ))}
            </div>
          </div>

          <div className="ed-panel">
            <div className="ed-kicker">PHASE 4 AGENT RISK ASSESSMENTS ({reasoning?.risk_assessments.length ?? 0})</div>
            <div style={{ display: "flex", flexDirection: "column", gap: "10px", marginTop: "12px" }}>
              {(reasoning?.risk_assessments ?? []).map((r) => (
                <div key={r.target_id} style={{ borderBottom: "1px solid var(--rule-hairline)", paddingBottom: "8px" }}>
                  <div style={{ display: "flex", justifyContent: "space-between" }}>
                    <span className="mono" style={{ fontWeight: 600 }}>{r.target_id}</span>
                    <span className="mono tabular">{r.risk_score}/100 ({r.risk_category})</span>
                  </div>
                  <p style={{ fontSize: "12px", color: "var(--ink-secondary)", marginTop: "4px" }}>
                    {r.explanation}
                  </p>
                </div>
              ))}
            </div>
          </div>
        </section>
      )}
    </div>
  );
}
