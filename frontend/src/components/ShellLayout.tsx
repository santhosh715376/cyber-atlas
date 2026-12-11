import { useEffect } from "react";
import { NavLink, Outlet, useLocation } from "react-router-dom";
import { Menu, X } from "lucide-react";
import { ContextInspector } from "./ContextInspector";
import { useScansList, useSystemTelemetry } from "../hooks/useAtlasQueries";
import { useAtlasStore } from "../store/useAtlasStore";

const NAV_SECTIONS = [
  { num: "01", label: "Overview", path: "/" },
  { num: "02", label: "Discovery", path: "/discovery" },
  { num: "03", label: "Vulnerabilities", path: "/vulnerabilities" },
  { num: "04", label: "AI Intelligence", path: "/ai-intelligence" },
  { num: "05", label: "Attack Paths", path: "/attack-paths" },
  { num: "06", label: "Risk Analysis", path: "/risk-analysis" },
  { num: "07", label: "Reports", path: "/reports" },
  { num: "08", label: "Scan Archive", path: "/archive" },
];

export function ShellLayout() {
  const location = useLocation();
  const isImmersive = location.pathname === "/attack-paths";

  const activeScanId = useAtlasStore((s) => s.activeScanId);
  const setActiveScanId = useAtlasStore((s) => s.setActiveScanId);
  const inspector = useAtlasStore((s) => s.inspector);
  const mobileNavOpen = useAtlasStore((s) => s.mobileNavOpen);
  const setMobileNavOpen = useAtlasStore((s) => s.setMobileNavOpen);

  const { data: scansList } = useScansList();
  const { health, readiness, graphHealth } = useSystemTelemetry();

  useEffect(() => {
    if (!activeScanId && scansList?.scans.length) {
      setActiveScanId(scansList.scans[0].scan_id);
    }
  }, [activeScanId, scansList, setActiveScanId]);

  const apiOperational = health.data?.backend === "operational";
  const neo4jUp =
    graphHealth.data?.neo4j_connected ??
    readiness.data?.dependencies.neo4j.status === "healthy";
  const ollamaUp = readiness.data?.dependencies.ollama.status === "healthy";

  return (
    <div className="atlas-shell">
      <header className="atlas-topbar">
        <div style={{ display: "flex", alignItems: "center", gap: "12px" }}>
          <button
            type="button"
            className="ca-btn mobile-only"
            style={{ minHeight: "32px", padding: "4px 8px" }}
            onClick={() => setMobileNavOpen(!mobileNavOpen)}
            aria-label="Toggle navigation index"
          >
            {mobileNavOpen ? <X size={16} /> : <Menu size={16} />}
          </button>
          <NavLink to="/" className="atlas-brand">
            <span className="atlas-brand-mark">CYBER//ATLAS</span>
            <span className="atlas-brand-sub">FORENSIC TOPOLOGY WORKSTATION</span>
          </NavLink>
        </div>

        <div className="atlas-topbar-controls">
          <label className="ed-kicker" htmlFor="active-scan-select">
            ACTIVE SCAN
          </label>
          <select
            id="active-scan-select"
            className="ca-select"
            value={activeScanId ?? ""}
            onChange={(e) => setActiveScanId(e.target.value || null)}
            style={{ maxWidth: "240px" }}
          >
            {!scansList?.scans.length && <option value="">No scans archived</option>}
            {scansList?.scans.map((scan) => (
              <option key={scan.scan_id} value={scan.scan_id}>
                {scan.target} ({scan.scan_id.slice(0, 8)})
              </option>
            ))}
          </select>
        </div>
      </header>

      <div className={`atlas-body ${inspector ? "has-inspector" : ""}`}>
        <nav
          className={`atlas-rail ${mobileNavOpen ? "open" : ""}`}
          aria-label="Primary section index"
        >
          <ul className="atlas-nav-list">
            {NAV_SECTIONS.map((item) => (
              <li key={item.path}>
                <NavLink
                  to={item.path}
                  end={item.path === "/"}
                  className={({ isActive }) => `atlas-nav-link ${isActive ? "active" : ""}`}
                  onClick={() => setMobileNavOpen(false)}
                >
                  <span className="atlas-nav-num">{item.num}</span>
                  <span>{item.label}</span>
                </NavLink>
              </li>
            ))}
          </ul>

          <div
            style={{
              borderTop: "1px solid var(--rule-hairline)",
              paddingTop: "14px",
              display: "flex",
              flexDirection: "column",
              gap: "6px",
            }}
          >
            <div className="ed-kicker">EPISTEMIC BOUNDARY</div>
            <p style={{ fontSize: "12px", color: "var(--ink-tertiary)" }}>
              Observed ports and CPE matches require local validation. Hypotheses are never marked as
              confirmed compromises.
            </p>
          </div>
        </nav>

        <main className={`atlas-main ${isImmersive ? "atlas-main--immersive" : ""}`}>
          <Outlet />
        </main>

        <ContextInspector />
      </div>

      <footer className="atlas-statusbar">
        <div style={{ display: "flex", alignItems: "center", gap: "16px", flexWrap: "wrap" }}>
          <span>
            API:{" "}
            <strong style={{ color: apiOperational ? "var(--ca-lime)" : "var(--ca-vermilion)" }}>
              {apiOperational ? "OPERATIONAL" : "UNREACHABLE"}
            </strong>
          </span>
          <span>
            NEO4J:{" "}
            <strong style={{ color: neo4jUp ? "var(--ca-lime)" : "var(--ca-vermilion)" }}>
              {neo4jUp ? "CONNECTED" : "UNAVAILABLE"}
            </strong>
          </span>
          <span>
            OLLAMA:{" "}
            <strong style={{ color: ollamaUp ? "var(--ca-lime)" : "var(--ca-muted)" }}>
              {ollamaUp ? "READY" : "UNAVAILABLE"}
            </strong>
          </span>
        </div>
        <div>
          SCAN: {activeScanId ? activeScanId.slice(0, 8).toUpperCase() : "NONE"}
        </div>
      </footer>
    </div>
  );
}
