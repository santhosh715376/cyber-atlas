import { useEffect, useRef } from "react";
import { useNavigate } from "react-router-dom";
import gsap from "gsap";
import { TopologyPreview } from "../components/TopologyPreview";
import {
  useAnalysesList,
  useAnalysisDetail,
  useGraphDetail,
  useGraphPaths,
  useReasoningDetail,
  useReasoningList,
  useScanDetail,
  useScansList,
  useSystemTelemetry,
} from "../hooks/useAtlasQueries";
import { useAtlasStore } from "../store/useAtlasStore";

export function OverviewPage() {
  const navigate = useNavigate();
  const rootRef = useRef<HTMLDivElement>(null);
  const activeScanId = useAtlasStore((s) => s.activeScanId);

  const { health, readiness, graphHealth } = useSystemTelemetry();
  const { data: scansList } = useScansList();
  const { data: analysesList } = useAnalysesList();
  const { data: reasoningList } = useReasoningList();

  const { data: activeScan } = useScanDetail(activeScanId);
  const { data: activeAnalysis } = useAnalysisDetail(activeScanId);
  const { data: activeReasoning } = useReasoningDetail(activeScanId);
  const { data: activeGraph } = useGraphDetail(activeScanId);
  const { data: activePaths } = useGraphPaths(activeScanId);

  useEffect(() => {
    if (!rootRef.current) return;
    const ctx = gsap.context(() => {
      gsap.from(".overview-stagger", {
        y: 12,
        opacity: 0,
        duration: 0.36,
        stagger: 0.05,
        ease: "power2.out",
        clearProps: "transform,opacity",
      });
    }, rootRef);
    return () => ctx.revert();
  }, []);

  const totalAssets = activeScan?.summary.total_hosts ?? 0;
  const openPorts = activeScan?.summary.total_open_ports ?? 0;
  const vulnCount = activeAnalysis?.summary.total_vulnerabilities ?? 0;
  const misconfigCount = activeAnalysis?.summary.total_misconfigurations ?? 0;
  const kevCount = activeAnalysis?.summary.known_exploited_count ?? 0;
  const pathCount = activePaths?.total_paths ?? activeReasoning?.attack_path_candidates.length ?? 0;

  const neo4jHealthy =
    graphHealth.data?.neo4j_connected ??
    readiness.data?.dependencies.neo4j.status === "healthy";
  const ollamaStatus = readiness.data?.dependencies.ollama.status ?? "unhealthy";

  const hasAnyScans = Boolean(scansList?.scans.length);

  return (
    <div ref={rootRef} style={{ display: "flex", flexDirection: "column", gap: "36px" }}>
      {/* Editorial Opening Composition */}
      <section className="overview-stagger" style={{ display: "flex", flexDirection: "column", gap: "14px" }}>
        <div className="ed-kicker">01 // CYBER//ATLAS INTELLIGENCE BRIEFING</div>
        <div className="atlas-overview-hero">
          <div>
            <h1 className="ed-display">
              NETWORK SECURITY
              <br />
              INTELLIGENCE
            </h1>
            <p style={{ marginTop: "14px", fontSize: "16px", color: "var(--ink-secondary)", maxWidth: "46ch" }}>
              Understanding the relationships behind network exposure.
            </p>
          </div>
          <div className="atlas-overview-hero-dossier">
            <div className="ed-kicker">ACTIVE DOSSIER</div>
            <div className="mono" style={{ fontSize: "15px", fontWeight: 600 }}>
              {activeScan ? `${activeScan.target} · ${activeScan.scan_id.slice(0, 8)}` : "NO ACTIVE SCAN"}
            </div>
            <div style={{ display: "flex", gap: "8px", flexWrap: "wrap" }}>
              <button type="button" className="ca-btn ca-btn-primary" onClick={() => navigate("/discovery")}>
                {hasAnyScans ? "LAUNCH DISCOVERY" : "START FIRST SCAN"}
              </button>
              <button type="button" className="ca-btn" onClick={() => navigate("/attack-paths")}>
                OPEN CARTOGRAPHY
              </button>
            </div>
          </div>
        </div>
        <hr className="ed-rule-strong" />
      </section>

      {/* Integrated Editorial Metrics + Network Topology Preview */}
      <section
        className="overview-stagger"
        style={{
          display: "grid",
          gridTemplateColumns: "repeat(auto-fit, minmax(min(100%, 280px), 1fr))",
          gap: "28px",
          alignItems: "start",
        }}
      >
        <div style={{ display: "flex", flexDirection: "column", gap: "20px" }}>
          <div className="ed-kicker">INTEGRATED TELEMETRY // ACTIVE SCAN</div>
          <div
            style={{
              display: "grid",
              gridTemplateColumns: "repeat(2, minmax(0, 1fr))",
              borderTop: "1px solid var(--rule-hairline)",
            }}
          >
            {[
              { label: "DISCOVERED ASSETS", val: totalAssets, note: `${openPorts} open ports` },
              { label: "POTENTIAL CVES", val: vulnCount, note: `${kevCount} CISA KEV` },
              { label: "EXPOSURE RULES", val: misconfigCount, note: "requires validation" },
              { label: "PATH HYPOTHESES", val: pathCount, note: "evidence-bounded" },
            ].map((metric, idx) => (
              <div
                key={metric.label}
                style={{
                  padding: "18px 14px",
                  borderBottom: "1px solid var(--rule-hairline)",
                  borderRight: idx % 2 === 0 ? "1px solid var(--rule-hairline)" : "none",
                }}
              >
                <div className="ed-kicker">{metric.label}</div>
                <div className="mono tabular" style={{ fontSize: "38px", fontWeight: 600, lineHeight: 1.1, marginTop: "6px" }}>
                  {metric.val}
                </div>
                <div className="mono" style={{ fontSize: "11px", color: "var(--ink-tertiary)", marginTop: "4px" }}>
                  {metric.note}
                </div>
              </div>
            ))}
          </div>

          {!hasAnyScans && (
            <div className="ed-panel" style={{ borderLeft: "3px solid var(--accent-alert)" }}>
              <div className="ed-kicker">EMPTY ARCHIVE</div>
              <p style={{ marginTop: "6px", color: "var(--ink-secondary)" }}>
                No reconnaissance scans are stored in <span className="mono">datasets/scans/</span> yet.
                Run an authorized scan in <strong>02 / Discovery</strong> to populate live host,
                vulnerability, reasoning, and graph telemetry.
              </p>
            </div>
          )}
        </div>

        <TopologyPreview
          graph={activeGraph}
          onOpenExplorer={() => navigate("/attack-paths")}
        />
      </section>

      {/* Risk Overview + Operational Timeline + System Health */}
      <section
        className="overview-stagger"
        style={{
          display: "grid",
          gridTemplateColumns: "repeat(auto-fit, minmax(260px, 1fr))",
          gap: "24px",
          borderTop: "1px solid var(--rule-hairline)",
          paddingTop: "24px",
        }}
      >
        {/* Risk Overview */}
        <div style={{ display: "flex", flexDirection: "column", gap: "12px" }}>
          <div className="ed-kicker">D // RISK DISTRIBUTION</div>
          <h2 className="ed-h2">Severity Breakdown</h2>
          {activeAnalysis ? (
            <div style={{ display: "flex", flexDirection: "column", gap: "8px" }}>
              {["Critical", "High", "Medium", "Low", "Informational"].map((level) => {
                const count = activeAnalysis.summary.severity_breakdown[level] ?? 0;
                const total = Math.max(1, vulnCount + misconfigCount);
                const pct = Math.round((count / total) * 100);
                return (
                  <div key={level} style={{ display: "grid", gridTemplateColumns: "96px 1fr 34px", alignItems: "center", gap: "8px" }}>
                    <span className="mono" style={{ fontSize: "11px" }}>{level}</span>
                    <div style={{ height: "6px", background: "var(--bg-inset)" }}>
                      <div
                        style={{
                          height: "100%",
                          width: `${pct}%`,
                          background: level === "Critical" ? "var(--ca-vermilion)" : "var(--ca-carbon)",
                        }}
                      />
                    </div>
                    <span className="mono tabular" style={{ fontSize: "11px", textAlign: "right" }}>{count}</span>
                  </div>
                );
              })}
            </div>
          ) : (
            <p style={{ color: "var(--ink-tertiary)", fontSize: "13px" }}>
              Execute Phase 3 vulnerability analysis to compute severity distribution.
            </p>
          )}
        </div>

        {/* Operational Timeline */}
        <div style={{ display: "flex", flexDirection: "column", gap: "12px" }}>
          <div className="ed-kicker">E // OPERATIONAL TIMELINE</div>
          <h2 className="ed-h2">Recent Activity</h2>
          <div style={{ display: "flex", flexDirection: "column", gap: "8px" }}>
            {(scansList?.scans.slice(0, 3) ?? []).map((scan) => (
              <div key={scan.scan_id} style={{ borderLeft: "2px solid var(--ca-ultramarine)", paddingLeft: "10px" }}>
                <div className="mono" style={{ fontSize: "12px", fontWeight: 600 }}>
                  SCAN // {scan.target}
                </div>
                <div className="mono" style={{ fontSize: "11px", color: "var(--ink-tertiary)" }}>
                  {scan.completed_at} · {scan.host_count} hosts · {scan.open_port_count} open
                </div>
              </div>
            ))}
            {(analysesList?.analyses.slice(0, 2) ?? []).map((a) => (
              <div key={a.analysis_id} style={{ borderLeft: "2px solid var(--ca-vermilion)", paddingLeft: "10px" }}>
                <div className="mono" style={{ fontSize: "12px", fontWeight: 600 }}>
                  ANALYSIS // {a.target}
                </div>
                <div className="mono" style={{ fontSize: "11px", color: "var(--ink-tertiary)" }}>
                  {a.analyzed_at} · {a.vulnerability_count} CVEs · {a.misconfiguration_count} exposures
                </div>
              </div>
            ))}
            {(reasoningList?.reasoning_results.slice(0, 1) ?? []).map((r) => (
              <div key={r.reasoning_id} style={{ borderLeft: "2px solid var(--ca-carbon)", paddingLeft: "10px" }}>
                <div className="mono" style={{ fontSize: "12px", fontWeight: 600 }}>
                  REASONING // {r.target} ({r.execution_status})
                </div>
                <div className="mono" style={{ fontSize: "11px", color: "var(--ink-tertiary)" }}>
                  {r.executed_at} · {r.attack_path_count} paths
                </div>
              </div>
            ))}
            {!hasAnyScans && (
              <p style={{ color: "var(--ink-tertiary)", fontSize: "13px" }}>
                No scan, analysis, or reasoning events recorded yet.
              </p>
            )}
          </div>
        </div>

        {/* Live System Health */}
        <div style={{ display: "flex", flexDirection: "column", gap: "12px" }}>
          <div className="ed-kicker">F // LIVE DEPENDENCY TELEMETRY</div>
          <h2 className="ed-h2">System Health</h2>
          <div style={{ display: "flex", flexDirection: "column", gap: "8px" }}>
            <div style={{ display: "flex", justifyContent: "space-between", borderBottom: "1px solid var(--rule-hairline)", paddingBottom: "6px" }}>
              <span className="mono">FastAPI Backend</span>
              <span className={`ca-tag ${health.data?.backend === "operational" ? "ca-tag--healthy" : "ca-tag--critical"}`}>
                {health.data?.backend === "operational" ? "HEALTHY" : "UNAVAILABLE"}
              </span>
            </div>
            <div style={{ display: "flex", justifyContent: "space-between", borderBottom: "1px solid var(--rule-hairline)", paddingBottom: "6px" }}>
              <span className="mono">Neo4j 5 Knowledge Graph</span>
              <span className={`ca-tag ${neo4jHealthy ? "ca-tag--healthy" : "ca-tag--critical"}`}>
                {neo4jHealthy ? "HEALTHY" : "UNAVAILABLE"}
              </span>
            </div>
            <div style={{ display: "flex", justifyContent: "space-between", borderBottom: "1px solid var(--rule-hairline)", paddingBottom: "6px" }}>
              <span className="mono">Ollama ({readiness.data?.dependencies.ollama.model ?? "qwen2.5:7b"})</span>
              <span
                className={`ca-tag ${
                  ollamaStatus === "healthy"
                    ? "ca-tag--healthy"
                    : ollamaStatus === "degraded"
                      ? "ca-tag--selected"
                      : "ca-tag--muted"
                }`}
              >
                {ollamaStatus.toUpperCase()}
              </span>
            </div>
            <div style={{ display: "flex", justifyContent: "space-between" }}>
              <span className="mono">Nmap Scanner</span>
              <span className="ca-tag ca-tag--muted">
                {activeScan ? "VERIFIED ON SCAN" : "CHECKED ON SCAN"}
              </span>
            </div>
          </div>
        </div>
      </section>
    </div>
  );
}
