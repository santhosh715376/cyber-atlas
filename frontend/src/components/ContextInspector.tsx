import { AnimatePresence, motion } from "framer-motion";
import { X } from "lucide-react";
import { useAtlasStore } from "../store/useAtlasStore";

export function ContextInspector() {
  const inspector = useAtlasStore((s) => s.inspector);
  const clearInspector = useAtlasStore((s) => s.clearInspector);

  return (
    <AnimatePresence>
      {inspector && (
        <motion.aside
          key={`${inspector.kind}`}
          initial={{ opacity: 0, x: 24 }}
          animate={{ opacity: 1, x: 0 }}
          exit={{ opacity: 0, x: 24 }}
          transition={{ duration: 0.2, ease: [0.23, 1, 0.32, 1] }}
          className="atlas-inspector"
          aria-label="Contextual detail inspector"
        >
          <div
            style={{
              display: "flex",
              alignItems: "center",
              justifyContent: "space-between",
              borderBottom: "1px solid var(--rule-hairline)",
              paddingBottom: "12px",
            }}
          >
            <div>
              <div className="ed-kicker">INSPECTOR // {inspector.kind.toUpperCase()}</div>
            </div>
            <button
              type="button"
              className="ca-btn"
              style={{ minHeight: "30px", padding: "4px 8px" }}
              onClick={clearInspector}
              aria-label="Close inspector"
            >
              <X size={14} />
            </button>
          </div>

          {inspector.kind === "host" && (
            <div style={{ display: "flex", flexDirection: "column", gap: "16px" }}>
              <div>
                <div className="mono" style={{ fontSize: "22px", fontWeight: 600 }}>
                  {inspector.data.ip_address}
                </div>
                <div className="ed-kicker" style={{ marginTop: "4px" }}>
                  STATUS: {inspector.data.status.toUpperCase()} ·{" "}
                  {inspector.data.hostname || "NO PTR HOSTNAME"}
                </div>
              </div>
              <hr className="ed-rule" />
              <div>
                <div className="ed-kicker" style={{ marginBottom: "8px" }}>
                  DISCOVERED SERVICES ({inspector.data.open_ports.length} OPEN)
                </div>
                {inspector.data.open_ports.length === 0 ? (
                  <p style={{ color: "var(--ink-tertiary)" }}>No open ports observed on this host.</p>
                ) : (
                  <div style={{ display: "flex", flexDirection: "column", gap: "8px" }}>
                    {inspector.data.open_ports.map((p) => (
                      <div
                        key={`${p.protocol}-${p.port}`}
                        style={{
                          border: "1px solid var(--rule-hairline)",
                          padding: "10px",
                          background: "var(--bg-canvas)",
                        }}
                      >
                        <div
                          className="mono"
                          style={{ display: "flex", justifyContent: "space-between", fontWeight: 600 }}
                        >
                          <span>
                            {p.port}/{p.protocol}
                          </span>
                          <span>{p.service || "unknown"}</span>
                        </div>
                        <div style={{ fontSize: "12px", color: "var(--ink-secondary)", marginTop: "4px" }}>
                          {p.product || "Unidentified product"} {p.version || ""}
                        </div>
                        {p.reason && (
                          <div className="mono" style={{ fontSize: "11px", color: "var(--ink-tertiary)", marginTop: "4px" }}>
                            reason: {p.reason}
                          </div>
                        )}
                      </div>
                    ))}
                  </div>
                )}
              </div>
            </div>
          )}

          {inspector.kind === "vulnerability" && (
            <div style={{ display: "flex", flexDirection: "column", gap: "14px" }}>
              <div className="mono" style={{ fontSize: "20px", fontWeight: 600 }}>
                {inspector.data.cve_id}
              </div>
              <div style={{ display: "flex", gap: "6px", flexWrap: "wrap" }}>
                <span className="ca-tag ca-tag--selected">{inspector.data.assessment_status}</span>
                {inspector.data.known_exploited && (
                  <span className="ca-tag ca-tag--critical">CISA KEV</span>
                )}
              </div>
              <p style={{ fontSize: "13px", color: "var(--ink-secondary)" }}>
                {inspector.data.description || "No description provided by NVD."}
              </p>
              <hr className="ed-rule" />
              <div className="mono" style={{ fontSize: "12px", display: "grid", gap: "6px" }}>
                <div>TARGET: {inspector.data.host_ip}:{inspector.data.port}/{inspector.data.protocol}</div>
                <div>CPE: {inspector.data.cpe || "N/A"}</div>
                <div>
                  CVSS: {inspector.data.cvss.score ?? "N/A"} ({inspector.data.cvss.severity ?? "Unknown"})
                </div>
                <div>
                  EPSS: {inspector.data.epss.score !== null ? `${(inspector.data.epss.score * 100).toFixed(2)}%` : "N/A"}
                </div>
              </div>
            </div>
          )}

          {inspector.kind === "misconfiguration" && (
            <div style={{ display: "flex", flexDirection: "column", gap: "14px" }}>
              <div className="mono" style={{ fontSize: "16px", fontWeight: 600 }}>
                {inspector.data.rule_id} // {inspector.data.rule_name}
              </div>
              <span className="ca-tag ca-tag--muted">{inspector.data.assessment_status}</span>
              <p style={{ fontSize: "13px" }}>{inspector.data.potential_impact}</p>
              <hr className="ed-rule" />
              <div>
                <div className="ed-kicker" style={{ marginBottom: "6px" }}>VALIDATION REQUIREMENTS</div>
                <ul style={{ margin: 0, paddingLeft: "18px", fontSize: "12px" }}>
                  {inspector.data.validation_requirements.map((req, idx) => (
                    <li key={idx}>{req}</li>
                  ))}
                </ul>
              </div>
            </div>
          )}

          {inspector.kind === "graph-node" && (
            <div style={{ display: "flex", flexDirection: "column", gap: "12px" }}>
              <div className="ca-tag ca-tag--selected" style={{ alignSelf: "flex-start" }}>
                {inspector.data.node_type}
              </div>
              <div className="mono" style={{ fontSize: "15px", fontWeight: 600, wordBreak: "break-word" }}>
                {inspector.data.node_id}
              </div>
              <div style={{ fontSize: "13px", color: "var(--ink-secondary)" }}>{inspector.data.label}</div>
              <div className="mono" style={{ fontSize: "11px", color: "var(--ink-tertiary)" }}>
                SOURCE: {inspector.data.source} · CONFIDENCE: {inspector.data.confidence || "n/a"}
              </div>
              <hr className="ed-rule" />
              <div className="ed-kicker">NODE PROPERTIES</div>
              <pre
                className="mono"
                style={{
                  margin: 0,
                  padding: "10px",
                  background: "var(--bg-canvas)",
                  border: "1px solid var(--rule-hairline)",
                  fontSize: "11px",
                  overflowX: "auto",
                  whiteSpace: "pre-wrap",
                }}
              >
                {JSON.stringify(inspector.data.properties, null, 2)}
              </pre>
            </div>
          )}

          {inspector.kind === "graph-edge" && (
            <div style={{ display: "flex", flexDirection: "column", gap: "12px" }}>
              <div className="ca-tag ca-tag--selected" style={{ alignSelf: "flex-start" }}>
                {inspector.data.relationship_type}
              </div>
              <div className="mono" style={{ fontSize: "12px", wordBreak: "break-word" }}>
                {inspector.data.source_node_id} → {inspector.data.target_node_id}
              </div>
              <div className="mono" style={{ fontSize: "11px" }}>
                STATUS: <strong>{inspector.data.relationship_status}</strong> · CONFIDENCE:{" "}
                <strong>{inspector.data.confidence}</strong>
              </div>
              <p style={{ fontSize: "13px" }}>{inspector.data.explanation}</p>
              <hr className="ed-rule" />
              <div className="ed-kicker">
                EVIDENCE REFERENCES ({inspector.data.evidence_references.length})
              </div>
              {inspector.data.evidence_references.length === 0 ? (
                <p style={{ fontSize: "12px", color: "var(--accent-alert)" }}>
                  No direct evidence references attached; treat relationship as hypothetical.
                </p>
              ) : (
                <div style={{ display: "flex", flexDirection: "column", gap: "8px" }}>
                  {inspector.data.evidence_references.map((ev, i) => (
                    <div
                      key={i}
                      style={{
                        border: "1px solid var(--rule-hairline)",
                        padding: "8px",
                        background: "var(--bg-canvas)",
                        fontSize: "12px",
                      }}
                    >
                      <div className="mono" style={{ fontSize: "11px", color: "var(--ink-tertiary)" }}>
                        {ev.source_type} {ev.cve_id ? `· ${ev.cve_id}` : ""}{" "}
                        {ev.rule_id ? `· ${ev.rule_id}` : ""}
                      </div>
                      <div style={{ marginTop: "4px" }}>{ev.detail}</div>
                    </div>
                  ))}
                </div>
              )}
            </div>
          )}

          {inspector.kind === "attack-path" && (
            <div style={{ display: "flex", flexDirection: "column", gap: "12px" }}>
              <div className="mono" style={{ fontSize: "18px", fontWeight: 600 }}>
                {inspector.data.path_id}
              </div>
              <div style={{ fontWeight: 600 }}>{inspector.data.title}</div>
              <div className="mono" style={{ fontSize: "11px" }}>
                HYPOTHESIS: {String(inspector.data.is_hypothesis).toUpperCase()} · REACHABILITY:{" "}
                {inspector.data.reachability_status.toUpperCase()}
              </div>
              <p style={{ fontSize: "13px" }}>{inspector.data.potential_impact}</p>
              <hr className="ed-rule" />
              <div className="ed-kicker">VALIDATION REQUIREMENTS</div>
              <ul style={{ margin: 0, paddingLeft: "18px", fontSize: "12px" }}>
                {inspector.data.validation_requirements.map((item, i) => (
                  <li key={i}>{item}</li>
                ))}
              </ul>
            </div>
          )}
        </motion.aside>
      )}
    </AnimatePresence>
  );
}
