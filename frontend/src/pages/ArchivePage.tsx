import { useNavigate } from "react-router-dom";
import {
  useAnalysesList,
  useReasoningList,
  useScansList,
} from "../hooks/useAtlasQueries";
import { useAtlasStore } from "../store/useAtlasStore";

export function ArchivePage() {
  const navigate = useNavigate();
  const activeScanId = useAtlasStore((s) => s.activeScanId);
  const setActiveScanId = useAtlasStore((s) => s.setActiveScanId);

  const { data: scans } = useScansList();
  const { data: analyses } = useAnalysesList();
  const { data: reasonings } = useReasoningList();

  const analysisMap = new Map(analyses?.analyses.map((a) => [a.scan_id, a]) ?? []);
  const reasoningMap = new Map(reasonings?.reasoning_results.map((r) => [r.scan_id, r]) ?? []);

  return (
    <div style={{ display: "flex", flexDirection: "column", gap: "24px" }}>
      <header>
        <div className="ed-kicker">08 // SCAN ARCHIVE · ARTIFACT PROVENANCE</div>
        <h1 className="ed-h1">Persisted Reconnaissance, Analysis & Reasoning Index</h1>
        <hr className="ed-rule-strong" style={{ marginTop: "14px" }} />
      </header>

      {!scans?.scans.length ? (
        <div className="ed-panel">
          No scans archived yet. Execute an authorized scan in <strong>02 / Discovery</strong>.
        </div>
      ) : (
        <div style={{ display: "flex", flexDirection: "column", gap: "10px" }}>
          {scans.scans.map((scan) => {
            const analysis = analysisMap.get(scan.scan_id);
            const reasoning = reasoningMap.get(scan.scan_id);
            const isActive = scan.scan_id === activeScanId;

            return (
              <div
                key={scan.scan_id}
                className="ed-panel"
                style={{
                  border: isActive
                    ? "2px solid var(--accent-selected)"
                    : "1px solid var(--rule-hairline)",
                  display: "flex",
                  justifyContent: "space-between",
                  alignItems: "center",
                  flexWrap: "wrap",
                  gap: "12px",
                }}
              >
                <div>
                  <div className="mono" style={{ fontSize: "16px", fontWeight: 600 }}>
                    {scan.target}{" "}
                    <span style={{ fontSize: "12px", color: "var(--ink-tertiary)", fontWeight: 400 }}>
                      {scan.scan_id}
                    </span>
                  </div>
                  <div className="mono" style={{ fontSize: "11px", color: "var(--ink-tertiary)", marginTop: "4px" }}>
                    {scan.completed_at} · {scan.host_count} hosts · {scan.open_port_count} open ports
                  </div>
                  <div style={{ display: "flex", gap: "6px", marginTop: "8px", flexWrap: "wrap" }}>
                    <span className="ca-tag ca-tag--healthy">PHASE 2 SCANNED</span>
                    <span className={`ca-tag ${analysis ? "ca-tag--healthy" : "ca-tag--muted"}`}>
                      {analysis
                        ? `PHASE 3 (${analysis.vulnerability_count} CVES)`
                        : "PHASE 3 PENDING"}
                    </span>
                    <span className={`ca-tag ${reasoning ? "ca-tag--healthy" : "ca-tag--muted"}`}>
                      {reasoning
                        ? `PHASE 4 (${reasoning.attack_path_count} PATHS)`
                        : "PHASE 4 PENDING"}
                    </span>
                  </div>
                </div>

                <div style={{ display: "flex", gap: "8px", flexWrap: "wrap" }}>
                  <button
                    type="button"
                    className={`ca-btn ${isActive ? "ca-btn-accent" : ""}`}
                    onClick={() => setActiveScanId(scan.scan_id)}
                  >
                    {isActive ? "ACTIVE" : "SELECT"}
                  </button>
                  <button
                    type="button"
                    className="ca-btn"
                    onClick={() => {
                      setActiveScanId(scan.scan_id);
                      navigate("/attack-paths");
                    }}
                  >
                    EXPLORER
                  </button>
                </div>
              </div>
            );
          })}
        </div>
      )}
    </div>
  );
}
