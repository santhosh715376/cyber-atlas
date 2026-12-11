import { Printer } from "lucide-react";
import { useAnalysisDetail, useReasoningDetail, useScanDetail } from "../hooks/useAtlasQueries";
import { useAtlasStore } from "../store/useAtlasStore";

export function ReportsPage() {
  const activeScanId = useAtlasStore((s) => s.activeScanId);
  const { data: scan } = useScanDetail(activeScanId);
  const { data: analysis } = useAnalysisDetail(activeScanId);
  const { data: reasoning, isLoading } = useReasoningDetail(activeScanId);
  const report = reasoning?.security_report;

  const fallbackStats =
    report?.verified_statistics && Object.keys(report.verified_statistics).length > 0
      ? report.verified_statistics
      : scan || analysis
        ? {
            total_hosts: scan?.summary.total_hosts ?? analysis?.summary.total_hosts_analyzed ?? 0,
            hosts_up: scan?.summary.hosts_up ?? analysis?.summary.total_hosts_analyzed ?? 0,
            total_open_ports: scan?.summary.total_open_ports ?? analysis?.summary.total_open_services ?? 0,
            total_vulnerabilities: analysis?.summary.total_vulnerabilities ?? 0,
            known_exploited_count: analysis?.summary.known_exploited_count ?? 0,
            total_misconfigurations: analysis?.summary.total_misconfigurations ?? 0,
            unresolved_services: analysis?.summary.unresolved_services ?? 0,
          }
        : null;

  const factualSummaryText =
    report?.factual_summary ||
    (fallbackStats
      ? `Verified Ground Truth (Phase 2 & Phase 3): ${fallbackStats.hosts_up}/${fallbackStats.total_hosts} host(s) up, ${fallbackStats.total_open_ports} open port(s), ${fallbackStats.total_vulnerabilities} CVE finding(s) (${fallbackStats.known_exploited_count} KEV), ${fallbackStats.total_misconfigurations} exposure observation(s), and ${fallbackStats.unresolved_services} unresolved service fingerprint(s).`
      : "");

  const uniqueLimitations = Array.from(new Set(report?.assessment_limitations ?? []));

  return (
    <div style={{ display: "flex", flexDirection: "column", gap: "24px", maxWidth: "880px" }}>
      <header style={{ display: "flex", justifyContent: "space-between", alignItems: "flex-end", gap: "16px", flexWrap: "wrap" }}>
        <div>
          <div className="ed-kicker">07 // SECURITY ASSESSMENT DOCUMENT</div>
          <h1 className="ed-h1">CYBER//ATLAS Technical Intelligence Report</h1>
        </div>
        <button
          type="button"
          className="ca-btn no-print"
          disabled={!report}
          onClick={() => window.print()}
        >
          <Printer size={14} /> PRINT / EXPORT PDF
        </button>
      </header>
      <hr className="ed-rule-strong" />

      {isLoading && <p className="mono">Loading report...</p>}

      {!isLoading && !report && (
        <div className="ed-panel">
          No Phase 4 SecurityReport is available for the active scan. Execute LangGraph reasoning in{" "}
          <strong>04 / AI Intelligence</strong>.
        </div>
      )}

      {report && reasoning && (
        <article style={{ display: "flex", flexDirection: "column", gap: "24px" }}>
          <div className="mono" style={{ fontSize: "12px", color: "var(--ink-tertiary)" }}>
            SCAN ID: {reasoning.scan_id} · TARGET: {reasoning.target} · GENERATED: {reasoning.executed_at}
          </div>

          {(factualSummaryText || fallbackStats) && (
            <section className="ed-panel" style={{ borderLeft: "3px solid var(--ca-ultramarine)" }}>
              <div className="ed-kicker">00 // VERIFIED GROUND-TRUTH TELEMETRY (PHASE 2 &amp; 3)</div>
              {factualSummaryText && (
                <p style={{ marginTop: "8px", fontSize: "14px", fontWeight: 500 }}>
                  {factualSummaryText}
                </p>
              )}
              {fallbackStats && (
                <div className="mono" style={{ fontSize: "11px", color: "var(--ink-secondary)", marginTop: "8px", display: "flex", gap: "14px", flexWrap: "wrap" }}>
                  <span>HOSTS UP: {String(fallbackStats.hosts_up ?? 0)}/{String(fallbackStats.total_hosts ?? 0)}</span>
                  <span>OPEN PORTS: {String(fallbackStats.total_open_ports ?? 0)}</span>
                  <span>VULNS: {String(fallbackStats.total_vulnerabilities ?? 0)}</span>
                  <span>KEV: {String(fallbackStats.known_exploited_count ?? 0)}</span>
                  <span>MISCONFIGS: {String(fallbackStats.total_misconfigurations ?? 0)}</span>
                  <span>UNRESOLVED: {String(fallbackStats.unresolved_services ?? 0)}</span>
                </div>
              )}
            </section>
          )}

          {report.llm_narrative_warnings && report.llm_narrative_warnings.length > 0 && (
            <section className="ed-panel" style={{ borderLeft: "3px solid var(--ca-vermilion)" }}>
              <div className="ed-kicker">NARRATIVE CONSISTENCY WARNINGS ({report.llm_narrative_warnings.length})</div>
              <ul style={{ margin: "6px 0 0", paddingLeft: "18px", fontSize: "12px", color: "var(--ca-vermilion)" }}>
                {report.llm_narrative_warnings.map((w, i) => (
                  <li key={i}>{w}</li>
                ))}
              </ul>
            </section>
          )}

          <section>
            <div className="ed-kicker">01 // EXECUTIVE SUMMARY (LLM COMMENTARY)</div>
            <p style={{ marginTop: "6px", fontSize: "15px" }}>{report.executive_summary}</p>
          </section>

          <hr className="ed-rule" />

          <section style={{ display: "grid", gridTemplateColumns: "1fr 1fr", gap: "20px" }}>
            <div>
              <div className="ed-kicker">02 // RECONNAISSANCE SUMMARY</div>
              <p style={{ marginTop: "6px" }}>{report.reconnaissance_summary}</p>
            </div>
            <div>
              <div className="ed-kicker">03 // VULNERABILITY SUMMARY</div>
              <p style={{ marginTop: "6px" }}>{report.vulnerability_summary}</p>
            </div>
          </section>

          <hr className="ed-rule" />

          <section>
            <div className="ed-kicker">04 // MISCONFIGURATION OBSERVATIONS</div>
            <p style={{ marginTop: "6px" }}>{report.misconfiguration_summary}</p>
          </section>

          <section>
            <div className="ed-kicker">05 // POTENTIAL ATTACK-PATH FINDINGS</div>
            <ul style={{ margin: "8px 0 0", paddingLeft: "20px" }}>
              {report.attack_path_findings.map((f, i) => (
                <li key={i}>{f}</li>
              ))}
            </ul>
          </section>

          <section>
            <div className="ed-kicker">06 // RISK PRIORITIZATION</div>
            <p style={{ marginTop: "6px" }}>{report.risk_prioritization_summary}</p>
          </section>

          <section style={{ display: "grid", gridTemplateColumns: "1fr 1fr", gap: "20px" }}>
            <div className="ed-panel">
              <div className="ed-kicker">07 // RECOMMENDED REMEDIATION</div>
              <ul style={{ margin: "8px 0 0", paddingLeft: "18px", fontSize: "13px" }}>
                {report.recommended_remediation.map((r, i) => (
                  <li key={i}>{r}</li>
                ))}
              </ul>
            </div>
            <div className="ed-panel">
              <div className="ed-kicker">08 // ASSUMPTIONS & LIMITATIONS</div>
              <ul style={{ margin: "8px 0 0", paddingLeft: "18px", fontSize: "13px" }}>
                {report.assumptions.map((a) => (
                  <li key={a.assumption_id}>{a.statement}</li>
                ))}
                {uniqueLimitations.map((lim, i) => (
                  <li key={`lim-${i}`}>{lim}</li>
                ))}
              </ul>
            </div>
          </section>
        </article>
      )}
    </div>
  );
}
