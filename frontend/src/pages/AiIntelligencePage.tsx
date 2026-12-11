import { useEffect, useState } from "react";
import { useQueryClient } from "@tanstack/react-query";
import {
  useReasoningDetail,
  useReasoningJobs,
  useReasoningJobStatus,
  useSubmitReasoningJobMutation,
} from "../hooks/useAtlasQueries";
import { useAtlasStore } from "../store/useAtlasStore";
import { ApiError } from "../api/client";

const WORKFLOW_STAGES = [
  { key: "reconnaissance_analysis", label: "RECONNAISSANCE" },
  { key: "vulnerability_analysis", label: "VULNERABILITY INTELLIGENCE" },
  { key: "attack_path_reasoning", label: "ATTACK-PATH REASONING" },
  { key: "risk_assessment", label: "RISK ASSESSMENT" },
  { key: "report_generation", label: "SECURITY REPORT" },
];

export function AiIntelligencePage() {
  const qc = useQueryClient();
  const activeScanId = useAtlasStore((s) => s.activeScanId);
  const [trackedJobId, setTrackedJobId] = useState<string | null>(null);

  const { data: reasoning, error, isLoading } = useReasoningDetail(activeScanId);
  const { data: jobsList } = useReasoningJobs(activeScanId);
  const submitJob = useSubmitReasoningJobMutation();

  const latestPersistedJob = jobsList?.jobs[0] ?? null;
  const effectiveJobId =
    trackedJobId ??
    (latestPersistedJob && (latestPersistedJob.status === "queued" || latestPersistedJob.status === "running")
      ? latestPersistedJob.job_id
      : null);

  const { data: polledJob } = useReasoningJobStatus(effectiveJobId);
  const activeJob = polledJob ?? latestPersistedJob;
  const isJobActive =
    activeJob?.status === "queued" || activeJob?.status === "running" || submitJob.isPending;

  useEffect(() => {
    setTrackedJobId(null);
  }, [activeScanId]);

  useEffect(() => {
    if (!activeScanId || !polledJob) return;
    if (polledJob.status === "completed" || polledJob.status === "partial") {
      qc.invalidateQueries({ queryKey: ["reasoning", activeScanId] });
      qc.invalidateQueries({ queryKey: ["reasonings"] });
      qc.invalidateQueries({ queryKey: ["reasoning-jobs", activeScanId] });
    } else if (polledJob.status === "failed" || polledJob.status === "interrupted") {
      qc.invalidateQueries({ queryKey: ["reasoning-jobs", activeScanId] });
    }
  }, [activeScanId, polledJob, qc]);

  const stageStatuses =
    (activeJob && (activeJob.status === "queued" || activeJob.status === "running")
      ? activeJob.stage_statuses
      : (reasoning?.execution_metadata?.stage_statuses as Record<string, string> | undefined)) ??
    activeJob?.stage_statuses ??
    {};

  const runErr =
    submitJob.error instanceof ApiError
      ? `${submitJob.error.status}: ${submitJob.error.detail}`
      : submitJob.error?.message;

  const overallStatus = activeJob && (activeJob.status === "queued" || activeJob.status === "running")
    ? activeJob.status
    : activeJob?.status === "interrupted" && !reasoning
      ? activeJob.status
      : reasoning?.execution_status ?? activeJob?.status ?? "IDLE";

  return (
    <div style={{ display: "flex", flexDirection: "column", gap: "24px" }}>
      <header style={{ display: "flex", justifyContent: "space-between", alignItems: "flex-end", flexWrap: "wrap", gap: "16px" }}>
        <div>
          <div className="ed-kicker">04 // AI SECURITY ANALYST · LANGGRAPH AGENT ORCHESTRATION</div>
          <h1 className="ed-h1">Multi-Agent Attack-Path Hypothesis Engine</h1>
        </div>
        <button
          type="button"
          className="ca-btn ca-btn-primary"
          disabled={!activeScanId || isJobActive}
          onClick={() => {
            if (!activeScanId) return;
            submitJob.mutate(activeScanId, {
              onSuccess: (accepted) => setTrackedJobId(accepted.job_id),
            });
          }}
        >
          {isJobActive
            ? `JOB ${(activeJob?.status ?? "QUEUED").toUpperCase()}...`
            : "QUEUE LANGGRAPH REASONING JOB"}
        </button>
      </header>
      <hr className="ed-rule-strong" />

      {runErr && (
        <div role="alert" className="ed-panel" style={{ borderLeft: "3px solid var(--ca-vermilion)" }}>
          <strong className="mono">WORKFLOW NOTICE:</strong> {runErr}
        </div>
      )}

      {activeJob && (
        <div
          className="ed-panel"
          style={{
            display: "flex",
            justifyContent: "space-between",
            alignItems: "center",
            flexWrap: "wrap",
            gap: "12px",
            borderLeft:
              activeJob.status === "failed" || activeJob.status === "interrupted"
                ? "3px solid var(--ca-vermilion)"
                : activeJob.status === "completed"
                  ? "3px solid var(--ca-lime)"
                  : "3px solid var(--ca-ultramarine)",
          }}
        >
          <div className="mono" style={{ fontSize: "12px" }}>
            JOB {activeJob.job_id.slice(0, 8)} · STATUS: {activeJob.status.toUpperCase()} · STAGE:{" "}
            {(activeJob.current_stage ?? "pending").toUpperCase()}
          </div>
          {activeJob.error && (
            <div className="mono" style={{ fontSize: "11px", color: "var(--ca-vermilion)" }}>
              {activeJob.error}
            </div>
          )}
        </div>
      )}

      {!activeScanId && (
        <div className="ed-panel">Select an active scan to inspect or execute LangGraph reasoning.</div>
      )}

      {activeScanId && !isLoading && error && !runErr && !isJobActive && (
        <div className="ed-panel">
          <div className="ed-kicker">NO REASONING RECORD FOR ACTIVE SCAN</div>
          <p style={{ marginTop: "6px" }}>
            Ensure Phase 2 scan and Phase 3 vulnerability analysis exist, and Ollama is running before
            queuing background LangGraph reasoning.
          </p>
        </div>
      )}

      {/* LangGraph Node-Based Execution Diagram */}
      <section className="ed-panel-dark topology-grid-bg" style={{ display: "flex", flexDirection: "column", gap: "14px" }}>
        <div style={{ display: "flex", justifyContent: "space-between", flexWrap: "wrap", gap: "8px" }}>
          <span className="mono" style={{ fontSize: "11px", color: "var(--ink-on-dark-muted)" }}>
            LANGGRAPH STATEGRAPH PIPELINE
          </span>
          <span className="mono" style={{ fontSize: "11px" }}>
            STATUS: {String(overallStatus).toUpperCase()} · MODEL:{" "}
            {String(reasoning?.model_info?.model ?? activeJob?.model ?? "qwen2.5:1.5b")}
          </span>
        </div>

        <div style={{ display: "flex", flexDirection: "column", alignItems: "center", gap: "6px" }}>
          {WORKFLOW_STAGES.map((stage, idx) => {
            const st = stageStatuses[stage.key] ?? "idle";
            const badgeColor =
              st === "completed"
                ? "var(--ca-lime)"
                : st === "failed"
                  ? "var(--ca-vermilion)"
                  : "var(--ca-muted)";
            return (
              <div key={stage.key} style={{ display: "flex", flexDirection: "column", alignItems: "center", width: "100%", maxWidth: "460px" }}>
                <div
                  style={{
                    width: "100%",
                    display: "flex",
                    justifyContent: "space-between",
                    alignItems: "center",
                    padding: "10px 14px",
                    border: "1px solid var(--rule-dark-strong)",
                    background: "var(--ca-graphite)",
                  }}
                >
                  <span className="mono" style={{ fontSize: "12px", fontWeight: 600 }}>
                    {stage.label}
                  </span>
                  <span className="mono" style={{ fontSize: "11px", color: badgeColor }}>
                    {st.toUpperCase()}
                  </span>
                </div>
                {idx < WORKFLOW_STAGES.length - 1 && (
                  <div className="mono" style={{ color: "var(--ink-on-dark-muted)", fontSize: "12px", lineHeight: 1.2 }}>
                    |
                  </div>
                )}
              </div>
            );
          })}
        </div>
      </section>

      {reasoning && (
        <section style={{ display: "grid", gridTemplateColumns: "repeat(auto-fit, minmax(300px, 1fr))", gap: "20px" }}>
          <div className="ed-panel" style={{ display: "flex", flexDirection: "column", gap: "10px" }}>
            <div className="ed-kicker">RECONNAISSANCE AGENT SUMMARY</div>
            {reasoning.reconnaissance_summary && (
              <div className="mono" style={{ fontSize: "11px", color: "var(--ink-secondary)" }}>
                HOSTS UP: {reasoning.reconnaissance_summary.hosts_up}/{reasoning.reconnaissance_summary.total_hosts}
                {typeof reasoning.reconnaissance_summary.total_open_ports === "number"
                  ? ` · OPEN PORTS: ${reasoning.reconnaissance_summary.total_open_ports}`
                  : ""}
              </div>
            )}
            <p style={{ fontSize: "13px" }}>
              {reasoning.reconnaissance_summary?.exposed_services_summary ?? "Not generated."}
            </p>
            <div className="ed-kicker">DATA GAPS</div>
            <ul style={{ margin: 0, paddingLeft: "18px", fontSize: "12px" }}>
              {(reasoning.reconnaissance_summary?.data_gaps ?? []).map((g, i) => (
                <li key={i}>{g}</li>
              ))}
            </ul>
          </div>

          <div className="ed-panel" style={{ display: "flex", flexDirection: "column", gap: "10px" }}>
            <div className="ed-kicker">VULNERABILITY AGENT SUMMARY</div>
            {reasoning.vulnerability_summary && (
              <div className="mono" style={{ fontSize: "11px", color: "var(--ink-secondary)" }}>
                VULNS: {reasoning.vulnerability_summary.total_vulnerabilities} · KEV:{" "}
                {reasoning.vulnerability_summary.known_exploited_count} · MISCONFIGS:{" "}
                {reasoning.vulnerability_summary.total_misconfigurations} · UNRESOLVED:{" "}
                {reasoning.vulnerability_summary.unresolved_products_count}
              </div>
            )}
            <p style={{ fontSize: "13px" }}>
              {reasoning.vulnerability_summary?.summary_narrative ?? "Not generated."}
            </p>
            <div className="ed-kicker">VALIDATION WARNINGS ({reasoning.validation_warnings.length})</div>
            {reasoning.validation_warnings.length === 0 ? (
              <p className="mono" style={{ fontSize: "11px", color: "var(--ink-tertiary)" }}>
                All LLM references grounded against Phase 2 and Phase 3 datasets.
              </p>
            ) : (
              <ul style={{ margin: 0, paddingLeft: "18px", fontSize: "12px", color: "var(--ca-vermilion)" }}>
                {reasoning.validation_warnings.map((w, i) => (
                  <li key={i}>{w}</li>
                ))}
              </ul>
            )}
          </div>
        </section>
      )}

      {reasoning && reasoning.attack_path_candidates.length > 0 && (
        <section style={{ display: "flex", flexDirection: "column", gap: "12px" }}>
          <div className="ed-kicker">PROPOSED ATTACK-PATH HYPOTHESES ({reasoning.attack_path_candidates.length})</div>
          {reasoning.attack_path_candidates.map((path) => (
            <div key={path.path_id} className="ed-panel" style={{ display: "flex", flexDirection: "column", gap: "10px" }}>
              <div style={{ display: "flex", justifyContent: "space-between", flexWrap: "wrap", gap: "8px" }}>
                <span className="mono" style={{ fontWeight: 600 }}>
                  {path.path_id} // {path.title}
                </span>
                <div style={{ display: "flex", gap: "6px", flexWrap: "wrap" }}>
                  <span className="ca-tag ca-tag--selected">
                    {path.is_hypothesis ? "HYPOTHESIS" : "SUPPORTED"}
                  </span>
                  <span className="ca-tag">CONFIDENCE: {path.confidence.toUpperCase()}</span>
                  <span className="ca-tag">EVIDENCE: {path.supporting_evidence.length}</span>
                  <span className="ca-tag">REACHABILITY: {path.reachability_status.toUpperCase()}</span>
                </div>
              </div>
              <p style={{ fontSize: "13px" }}>{path.potential_impact}</p>
              <div style={{ display: "grid", gridTemplateColumns: "1fr 1fr", gap: "12px", fontSize: "12px" }}>
                <div>
                  <div className="ed-kicker">ASSUMPTIONS ({path.required_assumptions.length})</div>
                  <ul style={{ margin: "4px 0 0", paddingLeft: "18px" }}>
                    {path.required_assumptions.map((a) => (
                      <li key={a.assumption_id}>{a.statement}</li>
                    ))}
                  </ul>
                </div>
                <div>
                  <div className="ed-kicker">MISSING EVIDENCE</div>
                  <ul style={{ margin: "4px 0 0", paddingLeft: "18px" }}>
                    {path.missing_evidence.map((m, idx) => (
                      <li key={idx}>{m}</li>
                    ))}
                  </ul>
                </div>
              </div>
            </div>
          ))}
        </section>
      )}
    </div>
  );
}
