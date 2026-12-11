import { useState } from "react";
import { useRunScanMutation, useScanDetail, useScansList } from "../hooks/useAtlasQueries";
import { useAtlasStore } from "../store/useAtlasStore";
import { ApiError } from "../api/client";

export function DiscoveryPage() {
  const [targetInput, setTargetInput] = useState("127.0.0.1");
  const activeScanId = useAtlasStore((s) => s.activeScanId);
  const setActiveScanId = useAtlasStore((s) => s.setActiveScanId);
  const setInspector = useAtlasStore((s) => s.setInspector);
  const inspector = useAtlasStore((s) => s.inspector);

  const { data: scansList } = useScansList();
  const { data: activeScan, isLoading: loadingScan } = useScanDetail(activeScanId);
  const runScan = useRunScanMutation();

  const handleSubmit = (e: React.FormEvent) => {
    e.preventDefault();
    if (!targetInput.trim()) return;
    runScan.mutate(targetInput.trim(), {
      onSuccess: (created) => {
        setActiveScanId(created.scan_id);
      },
    });
  };

  const scanError =
    runScan.error instanceof ApiError
      ? `${runScan.error.status}: ${runScan.error.detail}`
      : runScan.error?.message;

  return (
    <div style={{ display: "flex", flexDirection: "column", gap: "28px" }}>
      <header style={{ display: "flex", flexDirection: "column", gap: "8px" }}>
        <div className="ed-kicker">02 // NETWORK DISCOVERY · FORENSIC INVENTORY</div>
        <h1 className="ed-h1">Authorized Reconnaissance & Asset Fingerprinting</h1>
        <p style={{ color: "var(--ink-secondary)", maxWidth: "62ch" }}>
          Targets must match the configured <span className="mono">SCAN_ALLOWED_CIDRS</span> allowlist.
          Select any discovered host panel to open its port and service inspector.
        </p>
        <hr className="ed-rule-strong" />
      </header>

      {/* Target Execution Form */}
      <section className="ed-panel" style={{ display: "flex", flexDirection: "column", gap: "12px" }}>
        <form
          onSubmit={handleSubmit}
          style={{ display: "flex", gap: "12px", flexWrap: "wrap", alignItems: "center" }}
        >
          <label htmlFor="scan-target-input" className="ed-kicker">
            AUTHORIZED IP / CIDR
          </label>
          <input
            id="scan-target-input"
            type="text"
            className="ca-input"
            value={targetInput}
            onChange={(e) => setTargetInput(e.target.value)}
            placeholder="127.0.0.1"
            style={{ minWidth: "240px", flex: "1 1 240px" }}
          />
          <button type="submit" className="ca-btn ca-btn-primary" disabled={runScan.isPending}>
            {runScan.isPending ? "EXECUTING NMAP..." : "RUN RECONNAISSANCE SCAN"}
          </button>
        </form>

        {scanError && (
          <div
            role="alert"
            style={{
              borderLeft: "3px solid var(--ca-vermilion)",
              padding: "8px 12px",
              background: "var(--bg-canvas)",
              fontSize: "12px",
            }}
          >
            <strong className="mono">SCAN ERROR:</strong> {scanError}
          </div>
        )}
      </section>

      {/* Active Scan Forensic Inventory */}
      <section style={{ display: "flex", flexDirection: "column", gap: "16px" }}>
        <div style={{ display: "flex", justifyContent: "space-between", alignItems: "baseline", flexWrap: "wrap", gap: "12px" }}>
          <div className="ed-kicker">
            DISCOVERED HOST PANELS{" "}
            {activeScan ? `// ${activeScan.summary.total_hosts} HOSTS · ${activeScan.summary.total_open_ports} OPEN PORTS` : ""}
          </div>
          {activeScan && (
            <div className="mono" style={{ fontSize: "11px", color: "var(--ink-tertiary)" }}>
              STATUS: {activeScan.scan_status.toUpperCase()} · COMPLETED {activeScan.completed_at}
            </div>
          )}
        </div>

        {loadingScan && <p className="mono">Loading scan dossier...</p>}

        {!loadingScan && (!activeScan || activeScan.hosts.length === 0) && (
          <div className="ed-panel">
            <p style={{ color: "var(--ink-secondary)" }}>
              {activeScan
                ? "Scan completed with 0 discovered hosts."
                : "No scan selected. Execute a new authorized scan above or select an archived scan below."}
            </p>
          </div>
        )}

        <div style={{ display: "grid", gridTemplateColumns: "repeat(auto-fill, minmax(300px, 1fr))", gap: "16px" }}>
          {activeScan?.hosts.map((host) => {
            const isSelected =
              inspector?.kind === "host" && inspector.data.ip_address === host.ip_address;
            return (
              <button
                key={host.ip_address}
                type="button"
                onClick={() => setInspector({ kind: "host", data: host })}
                style={{
                  textAlign: "left",
                  cursor: "pointer",
                  padding: "18px",
                  background: "var(--bg-elevated)",
                  border: isSelected
                    ? "2px solid var(--accent-selected)"
                    : "1px solid var(--rule-hairline)",
                  display: "flex",
                  flexDirection: "column",
                  gap: "10px",
                }}
              >
                <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center" }}>
                  <span className={`ca-tag ${host.status === "up" ? "ca-tag--healthy" : "ca-tag--muted"}`}>
                    {host.status.toUpperCase()}
                  </span>
                  <span className="mono" style={{ fontSize: "11px", color: "var(--ink-tertiary)" }}>
                    {host.open_ports.length} OPEN
                  </span>
                </div>

                <div className="mono tabular" style={{ fontSize: "24px", fontWeight: 600 }}>
                  {host.ip_address}
                </div>

                <div className="mono" style={{ fontSize: "12px", color: "var(--ink-secondary)" }}>
                  {host.hostname || "NO PTR HOSTNAME"}
                </div>

                <div style={{ display: "flex", flexWrap: "wrap", gap: "6px", marginTop: "4px" }}>
                  {host.open_ports.slice(0, 6).map((port) => (
                    <span key={`${port.protocol}-${port.port}`} className="ca-tag">
                      {port.port}/{port.protocol} {port.service || ""}
                    </span>
                  ))}
                </div>
              </button>
            );
          })}
        </div>
      </section>

      {/* Scan History Strip */}
      <section style={{ display: "flex", flexDirection: "column", gap: "10px", borderTop: "1px solid var(--rule-hairline)", paddingTop: "20px" }}>
        <div className="ed-kicker">RECENT SCAN HISTORY ({scansList?.total ?? 0})</div>
        <div style={{ display: "flex", flexDirection: "column", gap: "6px" }}>
          {scansList?.scans.map((s) => (
            <button
              key={s.scan_id}
              type="button"
              onClick={() => setActiveScanId(s.scan_id)}
              style={{
                display: "flex",
                justifyContent: "space-between",
                alignItems: "center",
                padding: "10px 12px",
                background: s.scan_id === activeScanId ? "var(--bg-elevated)" : "transparent",
                border: "1px solid var(--rule-hairline)",
                cursor: "pointer",
                textAlign: "left",
              }}
            >
              <span className="mono" style={{ fontWeight: 600 }}>
                {s.target} <span style={{ color: "var(--ink-tertiary)", fontWeight: 400 }}>({s.scan_id.slice(0, 8)})</span>
              </span>
              <span className="mono" style={{ fontSize: "11px", color: "var(--ink-tertiary)" }}>
                {s.host_count} hosts · {s.open_port_count} open · {s.completed_at}
              </span>
            </button>
          ))}
        </div>
      </section>
    </div>
  );
}
