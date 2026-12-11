import type {
  AnalysisListResponse,
  FindingsResponse,
  GraphBuildResponse,
  GraphHealthResponse,
  GraphPathsResponse,
  GraphSummaryResponse,
  HealthResponse,
  ReadinessResponse,
  ReasoningJobListResponse,
  ReasoningJobRecord,
  ReasoningJobSubmitResponse,
  ReasoningListResponse,
  RootResponse,
  ScanListResponse,
  ScanResult,
  SecurityReasoningResult,
  SerializedGraph,
  SeverityLevel,
  VulnerabilityAnalysisResult,
} from "../types/api";

const API_BASE = (import.meta.env.VITE_API_BASE_URL as string | undefined)?.replace(/\/+$/, "") ?? "";

export class ApiError extends Error {
  status: number;
  detail: string;

  constructor(status: number, detail: string) {
    super(detail);
    this.name = "ApiError";
    this.status = status;
    this.detail = detail;
  }
}

async function requestJson<T>(path: string, init?: RequestInit): Promise<T> {
  const response = await fetch(`${API_BASE}${path}`, {
    headers: {
      "Content-Type": "application/json",
      ...(init?.headers ?? {}),
    },
    ...init,
  });

  if (!response.ok) {
    let detail = `HTTP ${response.status}`;
    try {
      const payload = (await response.json()) as { detail?: unknown; error?: string };
      if (typeof payload.detail === "string") {
        detail = payload.detail;
      } else if (Array.isArray(payload.detail)) {
        detail = payload.detail.map((d) => JSON.stringify(d)).join("; ");
      } else if (payload.error) {
        detail = payload.error;
      }
    } catch {
      detail = response.statusText || detail;
    }
    throw new ApiError(response.status, detail);
  }

  return (await response.json()) as T;
}

export const atlasApi = {
  // Phase 1: Health & Readiness
  getRoot: () => requestJson<RootResponse>("/"),
  getHealth: () => requestJson<HealthResponse>("/health"),
  getReadiness: () => requestJson<ReadinessResponse>("/health/ready"),

  // Phase 2: Reconnaissance & Scans
  listScans: () => requestJson<ScanListResponse>("/api/scans"),
  getScan: (scanId: string) => requestJson<ScanResult>(`/api/scans/${encodeURIComponent(scanId)}`),
  runScan: (target: string) =>
    requestJson<ScanResult>("/api/scans", {
      method: "POST",
      body: JSON.stringify({ target }),
    }),

  // Phase 3: Vulnerability Intelligence
  listAnalyses: () => requestJson<AnalysisListResponse>("/api/analysis"),
  getAnalysis: (scanId: string) =>
    requestJson<VulnerabilityAnalysisResult>(`/api/analysis/${encodeURIComponent(scanId)}`),
  runAnalysis: (scanId: string) =>
    requestJson<VulnerabilityAnalysisResult>(`/api/analysis/${encodeURIComponent(scanId)}`, {
      method: "POST",
    }),
  getFindings: (
    scanId: string,
    filters?: {
      host_ip?: string;
      severity?: SeverityLevel | "";
      cve_id?: string;
      known_exploited?: boolean | null;
    },
  ) => {
    const params = new URLSearchParams();
    if (filters?.host_ip) params.set("host_ip", filters.host_ip);
    if (filters?.severity) params.set("severity", filters.severity);
    if (filters?.cve_id) params.set("cve_id", filters.cve_id);
    if (filters?.known_exploited !== undefined && filters?.known_exploited !== null) {
      params.set("known_exploited", String(filters.known_exploited));
    }
    const qs = params.toString();
    return requestJson<FindingsResponse>(
      `/api/analysis/${encodeURIComponent(scanId)}/findings${qs ? `?${qs}` : ""}`,
    );
  },

  // Phase 4: LangGraph Reasoning & Async Background Jobs
  listReasoning: () => requestJson<ReasoningListResponse>("/api/reasoning"),
  getReasoning: (scanId: string) =>
    requestJson<SecurityReasoningResult>(`/api/reasoning/${encodeURIComponent(scanId)}`),
  runReasoning: (scanId: string) =>
    requestJson<SecurityReasoningResult>(`/api/reasoning/${encodeURIComponent(scanId)}`, {
      method: "POST",
    }),
  submitReasoningJob: (scanId: string) =>
    requestJson<ReasoningJobSubmitResponse>(`/api/reasoning/${encodeURIComponent(scanId)}/jobs`, {
      method: "POST",
    }),
  listReasoningJobs: (scanId?: string | null) => {
    const qs = scanId ? `?scan_id=${encodeURIComponent(scanId)}` : "";
    return requestJson<ReasoningJobListResponse>(`/api/reasoning/jobs${qs}`);
  },
  getReasoningJobStatus: (jobId: string) =>
    requestJson<ReasoningJobRecord>(`/api/reasoning/jobs/${encodeURIComponent(jobId)}`),
  getReasoningJobResult: (jobId: string) =>
    requestJson<SecurityReasoningResult>(`/api/reasoning/jobs/${encodeURIComponent(jobId)}/result`),

  // Phase 5: NetworkX & Neo4j Knowledge Graph
  getGraphHealth: () => requestJson<GraphHealthResponse>("/api/graph/health"),
  buildGraph: (scanId: string) =>
    requestJson<GraphBuildResponse>(`/api/graph/${encodeURIComponent(scanId)}/build`, {
      method: "POST",
    }),
  getGraph: (scanId: string) =>
    requestJson<SerializedGraph>(`/api/graph/${encodeURIComponent(scanId)}`),
  getGraphSummary: (scanId: string) =>
    requestJson<GraphSummaryResponse>(`/api/graph/${encodeURIComponent(scanId)}/summary`),
  getGraphPaths: (scanId: string) =>
    requestJson<GraphPathsResponse>(`/api/graph/${encodeURIComponent(scanId)}/paths`),
};
