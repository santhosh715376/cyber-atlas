import { useMemo, useState } from "react";
import { useAnalysisDetail, useRunAnalysisMutation } from "../hooks/useAtlasQueries";
import { useAtlasStore } from "../store/useAtlasStore";
import type { MisconfigurationFinding, SeverityLevel, VulnerabilityFinding } from "../types/api";
import { ApiError } from "../api/client";

type SelectedFinding =
  | { type: "cve"; item: VulnerabilityFinding }
  | { type: "misc"; item: MisconfigurationFinding }
  | null;

export function VulnerabilitiesPage() {
  const activeScanId = useAtlasStore((s) => s.activeScanId);
  const { data: analysis, isLoading, error } = useAnalysisDetail(activeScanId);
  const runAnalysis = useRunAnalysisMutation();

  const [tab, setTab] = useState<"cve" | "misc">("cve");
  const [hostFilter, setHostFilter] = useState("");
  const [severityFilter, setSeverityFilter] = useState<SeverityLevel | "">("");
  const [kevOnly, setKevOnly] = useState(false);
  const [selected, setSelected] = useState<SelectedFinding>(null);

  const filteredVulns = useMemo(() => {
    if (!analysis) return [];
    return analysis.vulnerabilities.filter((v) => {
      if (hostFilter && !v.host_ip.includes(hostFilter.trim())) return false;
      if (severityFilter && v.risk?.priority !== severityFilter) return false;
      if (kevOnly && !v.known_exploited) return false;
      return true;
    });
  }, [analysis, hostFilter, severityFilter, kevOnly]);

  const filteredMiscs = useMemo(() => {
    if (!analysis) return [];
    return analysis.misconfigurations.filter((m) => {
      if (hostFilter && !m.host_ip.includes(hostFilter.trim())) return false;
      if (severityFilter && m.severity !== severityFilter) return false;
      return true;
    });
  }, [analysis, hostFilter, severityFilter]);

  const activeSelection: SelectedFinding =
    selected ??
    (tab === "cve" && filteredVulns[0]
      ? { type: "cve", item: filteredVulns[0] }
      : tab === "misc" && filteredMiscs[0]
        ? { type: "misc", item: filteredMiscs[0] }
        : null);

  const analysisErr =
    runAnalysis.error instanceof ApiError
      ? `${runAnalysis.error.status}: ${runAnalysis.error.detail}`
      : runAnalysis.error?.message;

  return (
    <div style={{ display: "flex", flexDirection: "column", gap: "24px" }}>
      <header style={{ display: "flex", justifyContent: "space-between", alignItems: "flex-end", flexWrap: "wrap", gap: "16px" }}>
        <div>
          <div className="ed-kicker">03 // VULNERABILITY INTELLIGENCE · RESEARCH DOSSIER</div>
          <h1 className="ed-h1">CPE Correlation, KEV, EPSS & Exposure Rules</h1>
        </div>
        <button
          type="button"
          className="ca-btn ca-btn-primary"
          disabled={!activeScanId || runAnalysis.isPending}
          onClick={() => activeScanId && runAnalysis.mutate(activeScanId)}
        >
          {runAnalysis.isPending ? "ANALYZING..." : "RUN PHASE 3 ANALYSIS"}
        </button>
      </header>
      <hr className="ed-rule-strong" />

      {analysisErr && (
        <div role="alert" className="ed-panel" style={{ borderLeft: "3px solid var(--ca-vermilion)" }}>
          <strong className="mono">ANALYSIS ERROR:</strong> {analysisErr}
        </div>
      )}

      {!activeScanId && (
        <div className="ed-panel">Select or execute a scan in 02 / Discovery first.</div>
      )}

      {activeScanId && !isLoading && error && (
        <div className="ed-panel">
          <div className="ed-kicker">NO PHASE 3 ANALYSIS RECORD</div>
          <p style={{ marginTop: "6px" }}>
            Click <strong>RUN PHASE 3 ANALYSIS</strong> to correlate this scan against NVD, CISA KEV,
            FIRST EPSS, and exposure rules.
          </p>
        </div>
      )}

      {analysis && (
        <div
          style={{
            display: "grid",
            gridTemplateColumns: "minmax(250px, 1fr) minmax(300px, 1.4fr) minmax(240px, 1fr)",
            gap: "20px",
            alignItems: "start",
          }}
        >
          {/* LEFT: Index & Filters */}
          <section style={{ borderRight: "1px solid var(--rule-hairline)", paddingRight: "16px", display: "flex", flexDirection: "column", gap: "12px" }}>
            <div style={{ display: "flex", gap: "6px" }}>
              <button
                type="button"
                className={`ca-btn ${tab === "cve" ? "ca-btn-accent" : ""}`}
                style={{ flex: 1, minHeight: "32px" }}
                onClick={() => {
                  setTab("cve");
                  setSelected(null);
                }}
              >
                CVES ({filteredVulns.length})
              </button>
              <button
                type="button"
                className={`ca-btn ${tab === "misc" ? "ca-btn-accent" : ""}`}
                style={{ flex: 1, minHeight: "32px" }}
                onClick={() => {
                  setTab("misc");
                  setSelected(null);
                }}
              >
                EXPOSURES ({filteredMiscs.length})
              </button>
            </div>

            <input
              type="text"
              className="ca-input"
              placeholder="Filter host IP..."
              value={hostFilter}
              onChange={(e) => setHostFilter(e.target.value)}
            />
            <select
              className="ca-select"
              value={severityFilter}
              onChange={(e) => setSeverityFilter((e.target.value as SeverityLevel) || "")}
              aria-label="Filter by severity"
            >
              <option value="">All severities</option>
              <option value="Critical">Critical</option>
              <option value="High">High</option>
              <option value="Medium">Medium</option>
              <option value="Low">Low</option>
              <option value="Informational">Informational</option>
            </select>
            {tab === "cve" && (
              <label className="mono" style={{ fontSize: "12px", display: "flex", alignItems: "center", gap: "8px" }}>
                <input type="checkbox" checked={kevOnly} onChange={(e) => setKevOnly(e.target.checked)} />
                CISA KEV EXPLOITED ONLY
              </label>
            )}

            <div style={{ display: "flex", flexDirection: "column", gap: "6px", maxHeight: "480px", overflowY: "auto" }}>
              {tab === "cve" &&
                filteredVulns.map((v) => {
                  const isSel = activeSelection?.type === "cve" && activeSelection.item.finding_id === v.finding_id;
                  return (
                    <button
                      key={v.finding_id}
                      type="button"
                      onClick={() => setSelected({ type: "cve", item: v })}
                      style={{
                        textAlign: "left",
                        cursor: "pointer",
                        padding: "10px",
                        background: isSel ? "var(--bg-elevated)" : "transparent",
                        border: isSel ? "1px solid var(--accent-selected)" : "1px solid var(--rule-hairline)",
                      }}
                    >
                      <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center" }}>
                        <span className="mono" style={{ fontWeight: 600 }}>{v.cve_id}</span>
                        <span className={`ca-tag ${v.known_exploited ? "ca-tag--critical" : ""}`}>
                          {v.risk?.priority ?? v.cvss.severity ?? "N/A"}
                        </span>
                      </div>
                      <div className="mono" style={{ fontSize: "11px", color: "var(--ink-tertiary)", marginTop: "4px" }}>
                        {v.host_ip}:{v.port} · {v.product || v.service || "unknown"}
                      </div>
                    </button>
                  );
                })}

              {tab === "misc" &&
                filteredMiscs.map((m) => {
                  const isSel = activeSelection?.type === "misc" && activeSelection.item.finding_id === m.finding_id;
                  return (
                    <button
                      key={m.finding_id}
                      type="button"
                      onClick={() => setSelected({ type: "misc", item: m })}
                      style={{
                        textAlign: "left",
                        cursor: "pointer",
                        padding: "10px",
                        background: isSel ? "var(--bg-elevated)" : "transparent",
                        border: isSel ? "1px solid var(--accent-selected)" : "1px solid var(--rule-hairline)",
                      }}
                    >
                      <div style={{ display: "flex", justifyContent: "space-between" }}>
                        <span className="mono" style={{ fontWeight: 600 }}>{m.rule_id}</span>
                        <span className="ca-tag">{m.severity}</span>
                      </div>
                      <div style={{ fontSize: "12px", marginTop: "4px" }}>{m.rule_name}</div>
                    </button>
                  );
                })}
            </div>
          </section>

          {/* CENTER: Selected Finding Details */}
          <section className="ed-panel" style={{ display: "flex", flexDirection: "column", gap: "16px" }}>
            {!activeSelection && (
              <p style={{ color: "var(--ink-tertiary)" }}>
                No findings match the active filters.
              </p>
            )}

            {activeSelection?.type === "cve" && (
              <>
                <div style={{ display: "flex", justifyContent: "space-between", alignItems: "flex-start", gap: "12px" }}>
                  <div>
                    <div className="ed-kicker">POTENTIAL VULNERABILITY // REQUIRES LOCAL VALIDATION</div>
                    <h2 className="mono" style={{ fontSize: "26px", marginTop: "4px" }}>
                      {activeSelection.item.cve_id}
                    </h2>
                  </div>
                  <div style={{ textAlign: "right" }}>
                    <span className={`ca-tag ${activeSelection.item.known_exploited ? "ca-tag--critical" : "ca-tag--selected"}`}>
                      {activeSelection.item.known_exploited ? "CISA KEV LISTED" : activeSelection.item.assessment_status}
                    </span>
                  </div>
                </div>

                <p style={{ color: "var(--ink-secondary)" }}>{activeSelection.item.description}</p>

                <div style={{ display: "grid", gridTemplateColumns: "1fr 1fr", gap: "12px" }}>
                  <div style={{ border: "1px solid var(--rule-hairline)", padding: "12px", background: "var(--bg-canvas)" }}>
                    <div className="ed-kicker">CVSS SEVERITY</div>
                    <div className="mono tabular" style={{ fontSize: "28px", fontWeight: 600, marginTop: "4px" }}>
                      {activeSelection.item.cvss.score ?? "N/A"}
                    </div>
                    <div className="mono" style={{ fontSize: "11px", color: "var(--ink-tertiary)" }}>
                      v{activeSelection.item.cvss.version ?? "?"} · {activeSelection.item.cvss.severity ?? "Unknown"}
                    </div>
                  </div>
                  <div style={{ border: "1px solid var(--rule-hairline)", padding: "12px", background: "var(--bg-canvas)" }}>
                    <div className="ed-kicker">EPSS PROBABILITY</div>
                    <div className="mono tabular" style={{ fontSize: "28px", fontWeight: 600, marginTop: "4px" }}>
                      {activeSelection.item.epss.score !== null
                        ? `${(activeSelection.item.epss.score * 100).toFixed(2)}%`
                        : "N/A"}
                    </div>
                    <div className="mono" style={{ fontSize: "11px", color: "var(--ink-tertiary)" }}>
                      percentile:{" "}
                      {activeSelection.item.epss.percentile !== null
                        ? `${(activeSelection.item.epss.percentile * 100).toFixed(1)}%`
                        : "N/A"}
                    </div>
                  </div>
                </div>

                {activeSelection.item.risk && (
                  <div style={{ borderTop: "1px solid var(--rule-hairline)", paddingTop: "12px" }}>
                    <div className="ed-kicker">PRIORITIZATION REASONS (SCORE {activeSelection.item.risk.score}/100)</div>
                    <ul style={{ margin: "6px 0 0", paddingLeft: "18px", fontSize: "13px" }}>
                      {activeSelection.item.risk.reasons.map((reason, idx) => (
                        <li key={idx}>{reason}</li>
                      ))}
                    </ul>
                  </div>
                )}
              </>
            )}

            {activeSelection?.type === "misc" && (
              <>
                <div className="ed-kicker">EXPOSURE OBSERVATION // NOT CONFIRMED EXPLOITABILITY</div>
                <h2 className="mono" style={{ fontSize: "22px" }}>
                  {activeSelection.item.rule_id} — {activeSelection.item.rule_name}
                </h2>
                <p>{activeSelection.item.potential_impact}</p>
                <div style={{ borderTop: "1px solid var(--rule-hairline)", paddingTop: "12px" }}>
                  <div className="ed-kicker">REMEDIATION</div>
                  <p style={{ marginTop: "4px", fontSize: "13px" }}>{activeSelection.item.remediation}</p>
                </div>
                <div style={{ borderTop: "1px solid var(--rule-hairline)", paddingTop: "12px" }}>
                  <div className="ed-kicker">VALIDATION REQUIREMENTS</div>
                  <ul style={{ margin: "6px 0 0", paddingLeft: "18px", fontSize: "13px" }}>
                    {activeSelection.item.validation_requirements.map((req, idx) => (
                      <li key={idx}>{req}</li>
                    ))}
                  </ul>
                </div>
              </>
            )}
          </section>

          {/* RIGHT: Affected Assets, Evidence & Intelligence Sources */}
          <section style={{ borderLeft: "1px solid var(--rule-hairline)", paddingLeft: "16px", display: "flex", flexDirection: "column", gap: "14px" }}>
            <div className="ed-kicker">AFFECTED ASSET & EVIDENCE</div>
            {activeSelection?.type === "cve" && (
              <>
                <div className="mono" style={{ fontSize: "13px", fontWeight: 600 }}>
                  {activeSelection.item.host_ip}:{activeSelection.item.port}/{activeSelection.item.protocol}
                </div>
                <div className="mono" style={{ fontSize: "11px", color: "var(--ink-tertiary)", wordBreak: "break-all" }}>
                  CPE: {activeSelection.item.cpe || "N/A"}
                </div>
                <ul style={{ margin: 0, paddingLeft: "16px", fontSize: "12px" }}>
                  {activeSelection.item.evidence.map((ev, idx) => (
                    <li key={idx}>{ev}</li>
                  ))}
                </ul>
                {activeSelection.item.references.length > 0 && (
                  <div>
                    <div className="ed-kicker" style={{ marginBottom: "4px" }}>NVD REFERENCES</div>
                    {activeSelection.item.references.slice(0, 4).map((url) => (
                      <a
                        key={url}
                        href={url}
                        target="_blank"
                        rel="noreferrer"
                        className="mono"
                        style={{ display: "block", fontSize: "11px", color: "var(--accent-selected)", overflow: "hidden", textOverflow: "ellipsis" }}
                      >
                        {url}
                      </a>
                    ))}
                  </div>
                )}
              </>
            )}
            {activeSelection?.type === "misc" && (
              <>
                <div className="mono" style={{ fontSize: "13px", fontWeight: 600 }}>
                  {activeSelection.item.host_ip}:{activeSelection.item.port}/{activeSelection.item.protocol}
                </div>
                <ul style={{ margin: 0, paddingLeft: "16px", fontSize: "12px" }}>
                  {activeSelection.item.evidence.map((ev, idx) => (
                    <li key={idx}>{ev}</li>
                  ))}
                </ul>
              </>
            )}
            <hr className="ed-rule" />
            <div className="ed-kicker">UNRESOLVED FINGERPRINTS ({analysis.unresolved_services.length})</div>
            {analysis.unresolved_services.map((u, idx) => (
              <div key={idx} className="mono" style={{ fontSize: "11px", color: "var(--ink-tertiary)" }}>
                {u.host_ip}:{u.port} ({u.product || u.service || "unknown"}) — {u.reason}
              </div>
            ))}
          </section>
        </div>
      )}
    </div>
  );
}
