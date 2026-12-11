import { MemoryRouter } from "react-router-dom";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { fireEvent, render, screen, waitFor } from "@testing-library/react";
import { beforeEach, describe, expect, it, vi } from "vitest";
import { AppRoutes } from "../App";
import { useAtlasStore } from "../store/useAtlasStore";

vi.mock("cytoscape", () => {
  const emptyCollection = () => ({
    removeClass: vi.fn().mockReturnThis(),
    addClass: vi.fn().mockReturnThis(),
    difference: vi.fn().mockImplementation(() => emptyCollection()),
    filter: vi.fn().mockImplementation(() => emptyCollection()),
  });
  return {
    default: vi.fn(() => ({
      on: vi.fn(),
      destroy: vi.fn(),
      fit: vi.fn(),
      zoom: vi.fn().mockReturnValue(1),
      center: vi.fn(),
      layout: vi.fn(() => ({ run: vi.fn() })),
      getElementById: vi.fn(() => ({ empty: () => true })),
      elements: vi.fn(() => emptyCollection()),
    })),
  };
});

const SCAN_ID = "11111111-2222-3333-4444-555555555555";

function buildFetchMock(emptyMode = false) {
  const scan = {
    scan_id: SCAN_ID,
    target: "127.0.0.1",
    scanner: "Nmap",
    scan_status: "completed",
    started_at: "2026-12-10T12:00:00+00:00",
    completed_at: "2026-12-10T12:00:05+00:00",
    metadata: {},
    hosts: [
      {
        ip_address: "127.0.0.1",
        addresses: [{ address: "127.0.0.1", type: "ipv4" }],
        hostname: "lab-host.local",
        hostnames: ["lab-host.local"],
        status: "up",
        reason: "syn-ack",
        open_ports: [
          {
            port: 80,
            protocol: "tcp",
            state: "open",
            service: "http",
            product: "Apache httpd",
            version: "2.4.58",
            extrainfo: null,
            method: "probed",
            confidence: 10,
            reason: "syn-ack",
          },
        ],
        ports: [],
      },
    ],
    summary: { total_hosts: 1, hosts_up: 1, total_open_ports: 1, total_ports: 1 },
  };

  const analysis = {
    analysis_id: "aaaa1111-2222-3333-4444-555555555555",
    scan_id: SCAN_ID,
    target: "127.0.0.1",
    analysis_status: "completed",
    analyzed_at: "2026-12-10T12:01:00+00:00",
    unavailable_sources: [],
    warnings: [],
    cpe_mappings: [],
    unresolved_services: [],
    vulnerabilities: [
      {
        finding_id: "vf-1",
        host_ip: "127.0.0.1",
        port: 80,
        protocol: "tcp",
        service: "http",
        product: "Apache httpd",
        version: "2.4.58",
        cpe: "cpe:2.3:a:apache:http_server:2.4.58:*:*:*:*:*:*:*",
        cve_id: "CVE-2024-38476",
        assessment_status: "potentially_affected",
        match_basis: "nvd_cpe_applicability",
        cvss: { version: "3.1", score: 9.1, severity: "CRITICAL", vector: "CVSS:3.1" },
        epss: { score: 0.75, percentile: 0.98, score_date: "2026-12-10" },
        known_exploited: true,
        kev_details: null,
        cwe_ids: ["CWE-20"],
        description: "Apache HTTP vulnerability requiring validation.",
        references: [],
        published_date: null,
        last_modified_date: null,
        applicability: [],
        evidence: ["Open tcp/80 on 127.0.0.1"],
        source: "NVD",
        risk: { priority: "Critical", score: 90.15, confidence: "medium", reasons: ["CISA KEV"] },
      },
    ],
    misconfigurations: [
      {
        finding_id: "mf-1",
        rule_id: "MISC-009",
        rule_name: "Unencrypted Protocol Indicator",
        description: "HTTP exposed",
        severity: "Low",
        assessment_status: "exposure_observation",
        host_ip: "127.0.0.1",
        port: 80,
        protocol: "tcp",
        service: "http",
        evidence: ["Open tcp/80"],
        potential_impact: "Cleartext traffic",
        remediation: "Enforce HTTPS",
        confidence: "low",
        validation_requirements: ["Verify HTTPS redirect"],
        risk: { priority: "Low", score: 20, confidence: "low", reasons: ["MISC-009"] },
      },
    ],
    summary: {
      total_hosts_analyzed: 1,
      total_open_services: 1,
      mapped_services: 1,
      unresolved_services: 0,
      total_vulnerabilities: 1,
      known_exploited_count: 1,
      total_misconfigurations: 1,
      severity_breakdown: { Critical: 1, High: 0, Medium: 0, Low: 1, Informational: 0 },
    },
  };

  const reasoning = {
    reasoning_id: "r-1",
    scan_id: SCAN_ID,
    target: "127.0.0.1",
    execution_status: "completed",
    executed_at: "2026-12-10T12:02:00+00:00",
    model_info: { model: "qwen2.5:7b" },
    reconnaissance_summary: {
      total_hosts: 1,
      hosts_up: 1,
      discovered_hosts: [],
      exposed_services_summary: "127.0.0.1 exposes 80/tcp.",
      key_observations: [],
      data_gaps: ["Hostname verified"],
      evidence_references: [],
    },
    vulnerability_summary: {
      total_vulnerabilities: 1,
      known_exploited_count: 1,
      total_misconfigurations: 1,
      unresolved_products_count: 0,
      highlighted_cves: ["CVE-2024-38476"],
      highlighted_misconfigurations: ["MISC-009"],
      summary_narrative: "CVE-2024-38476 potentially affects Apache.",
      weakness_observations: [],
      evidence_references: [],
    },
    attack_path_candidates: [
      {
        path_id: "AP-1",
        title: "Apache Web Exposure Hypothesis",
        starting_asset: "127.0.0.1",
        intermediate_assets: [],
        target_asset: "127.0.0.1",
        relevant_services: ["80/tcp"],
        relevant_cves: ["CVE-2024-38476"],
        relevant_misconfigurations: ["MISC-009"],
        nodes: [],
        relationships: [],
        supporting_evidence: [],
        required_assumptions: [
          {
            assumption_id: "A1",
            statement: "Vulnerable Apache module enabled",
            impact_if_false: "Not exploitable",
            validation_step: "Inspect httpd.conf",
          },
        ],
        missing_evidence: ["Local config"],
        reachability_status: "unknown",
        confidence: "medium",
        validation_requirements: ["Verify Apache version"],
        potential_impact: "Web server compromise",
        is_hypothesis: true,
      },
    ],
    risk_assessments: [
      {
        target_id: "AP-1",
        target_type: "attack_path",
        risk_score: 88,
        risk_category: "Critical",
        priority: "Critical",
        phase3_reference_score: 90.15,
        evidence_quality: "medium",
        relationship_confidence: "medium",
        explanation: "KEV-listed CVE on open HTTP port.",
        recommended_remediation: ["Patch Apache"],
      },
    ],
    security_report: {
      verified_statistics: {
        total_hosts: 1,
        hosts_up: 1,
        total_open_ports: 1,
        total_vulnerabilities: 1,
        known_exploited_count: 1,
        total_misconfigurations: 1,
        unresolved_services: 0,
      },
      factual_summary: "Verified Ground Truth (Phase 2 & Phase 3): Target 127.0.0.1 — 1/1 host up, 1 open port.",
      llm_narrative_warnings: [],
      executive_summary: "Executive summary for 127.0.0.1.",
      reconnaissance_summary: "1 host up.",
      vulnerability_summary: "1 KEV CVE.",
      misconfiguration_summary: "1 HTTP exposure.",
      attack_path_findings: ["AP-1 hypothesis"],
      risk_prioritization_summary: "Critical priority.",
      evidence: [],
      assumptions: [],
      recommended_remediation: ["Upgrade Apache"],
      assessment_limitations: ["No active exploitation executed."],
    },
    validation_warnings: [],
    errors: [],
    execution_metadata: {
      stage_statuses: {
        reconnaissance_analysis: "completed",
        vulnerability_analysis: "completed",
        attack_path_reasoning: "completed",
        risk_assessment: "completed",
        report_generation: "completed",
      },
    },
  };

  const graph = {
    scan_id: SCAN_ID,
    graph_type: "directed_multigraph",
    created_at: "2026-12-10T12:03:00+00:00",
    nodes: [
      {
        node_id: "HOST:127.0.0.1",
        node_type: "Host",
        label: "127.0.0.1",
        scan_id: SCAN_ID,
        properties: { ip_address: "127.0.0.1" },
        created_at: "2026-12-10T12:03:00+00:00",
        source: "Nmap",
        confidence: "high",
      },
    ],
    edges: [],
    statistics: {
      total_nodes: 1,
      total_edges: 0,
      hosts: 1,
      services: 0,
      vulnerabilities: 0,
      misconfigurations: 0,
      attack_paths: 0,
      evidence: 0,
    },
    validation_warnings: [],
  };

  const graphPaths = {
    scan_id: SCAN_ID,
    total_paths: 1,
    paths: [],
    prioritized_paths: [
      {
        path_id: "AP-1",
        title: "Apache Web Exposure Hypothesis",
        path_risk_score: 84.5,
        risk_category: "Critical",
        path_length: 2,
        supporting_evidence_count: 1,
        confidence: "medium",
        evidence_confidence: "medium",
        relationship_confidence: "medium",
        phase3_reference_max_score: 90.15,
        cvss_max_score: 9.1,
        epss_max_score: 0.75,
        kev_count: 1,
        assumption_count: 1,
        prioritization_explanation: "Priority score reflects triage urgency.",
      },
    ],
  };

  return vi.fn(async (input: RequestInfo | URL) => {
    const url = typeof input === "string" ? input : input.toString();
    const ok = (data: unknown) =>
      new Response(JSON.stringify(data), {
        status: 200,
        headers: { "Content-Type": "application/json" },
      });

    if (url.endsWith("/health")) return ok({ status: "healthy", backend: "operational" });
    if (url.endsWith("/health/ready")) {
      return ok({
        status: "degraded",
        ready: false,
        backend: "operational",
        dependencies: {
          neo4j: { status: "healthy", detail: "Connected" },
          ollama: { status: "unhealthy", detail: "Offline", model: "qwen2.5:7b", model_available: false },
        },
      });
    }
    if (url.endsWith("/api/graph/health")) {
      return ok({ status: "healthy", neo4j_connected: true, detail: "Connected" });
    }
    if (url.endsWith("/api/scans")) {
      return ok(
        emptyMode
          ? { total: 0, scans: [] }
          : {
              total: 1,
              scans: [
                {
                  scan_id: SCAN_ID,
                  target: "127.0.0.1",
                  scan_status: "completed",
                  started_at: scan.started_at,
                  completed_at: scan.completed_at,
                  host_count: 1,
                  open_port_count: 1,
                },
              ],
            },
      );
    }
    if (url.endsWith(`/api/scans/${SCAN_ID}`)) return ok(scan);
    if (url.endsWith("/api/analysis")) {
      return ok(emptyMode ? { total: 0, analyses: [] } : { total: 1, analyses: [] });
    }
    if (url.endsWith(`/api/analysis/${SCAN_ID}`)) return ok(analysis);
    if (url.endsWith("/api/reasoning")) {
      return ok(emptyMode ? { total: 0, reasoning_results: [] } : { total: 1, reasoning_results: [] });
    }
    if (url.endsWith(`/api/reasoning/${SCAN_ID}/jobs`)) {
      return ok({
        job_id: "99999999-1111-2222-3333-444444444444",
        scan_id: SCAN_ID,
        status: "queued",
        status_url: "/api/reasoning/jobs/99999999-1111-2222-3333-444444444444",
        result_url: "/api/reasoning/jobs/99999999-1111-2222-3333-444444444444/result",
        message: "Queued",
      });
    }
    if (url.includes("/api/reasoning/jobs")) {
      return ok({ total: 0, jobs: [] });
    }
    if (url.endsWith(`/api/reasoning/${SCAN_ID}`)) return ok(reasoning);
    if (url.endsWith(`/api/graph/${SCAN_ID}`)) return ok(graph);
    if (url.endsWith(`/api/graph/${SCAN_ID}/paths`)) return ok(graphPaths);
    return new Response(JSON.stringify({ detail: "Not found" }), { status: 404 });
  });
}

function renderAt(route: string) {
  const qc = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  return render(
    <QueryClientProvider client={qc}>
      <MemoryRouter initialEntries={[route]}>
        <AppRoutes />
      </MemoryRouter>
    </QueryClientProvider>,
  );
}

describe("CYBER//ATLAS Frontend Pages", () => {
  beforeEach(() => {
    useAtlasStore.setState({ activeScanId: SCAN_ID, inspector: null, mobileNavOpen: false });
    vi.stubGlobal("fetch", buildFetchMock(false));
  });

  it("renders Overview editorial composition and real health telemetry", async () => {
    renderAt("/");
    expect(screen.getByText(/NETWORK SECURITY/i)).toBeInTheDocument();
    await waitFor(() => {
      expect(screen.getAllByText("HEALTHY").length).toBeGreaterThanOrEqual(2);
    });
  });

  it("renders Discovery host panels and opens ContextInspector on selection", async () => {
    renderAt("/discovery");
    const hostCard = await screen.findByText("lab-host.local");
    fireEvent.click(hostCard.closest("button")!);
    expect(await screen.findByLabelText("Contextual detail inspector")).toBeInTheDocument();
    expect(screen.getByText(/Apache httpd 2\.4\.58/i)).toBeInTheDocument();
  });

  it("renders Vulnerabilities split view and switches between CVEs and exposures", async () => {
    renderAt("/vulnerabilities");
    expect(await screen.findByText("CISA KEV LISTED")).toBeInTheDocument();
    fireEvent.click(screen.getByText(/EXPOSURES \(1\)/i));
    expect(await screen.findByText(/MISC-009 — Unencrypted Protocol Indicator/i)).toBeInTheDocument();
  });

  it("renders AI Intelligence workflow stages and Attack-Path Explorer canvas", async () => {
    renderAt("/ai-intelligence");
    expect(await screen.findByText("ATTACK-PATH REASONING")).toBeInTheDocument();
    expect(await screen.findByText(/QUEUE LANGGRAPH REASONING JOB/i)).toBeInTheDocument();
    expect(await screen.findByText(/HOSTS UP: 1\/1/i)).toBeInTheDocument();
    expect(await screen.findByText(/AP-1 \/\/ Apache Web Exposure Hypothesis/i)).toBeInTheDocument();
    expect(await screen.findByText(/CONFIDENCE: MEDIUM/i)).toBeInTheDocument();
  });

  it("renders Risk Analysis, Reports, Archive, and Attack-Path Explorer", async () => {
    renderAt("/risk-analysis");
    expect(await screen.findByText("84.5")).toBeInTheDocument();
    expect(await screen.findByText(/EVIDENCE CONF: MEDIUM/i)).toBeInTheDocument();
    expect(await screen.findByText(/REL CONF: MEDIUM/i)).toBeInTheDocument();

    renderAt("/reports");
    expect(await screen.findByText(/VERIFIED GROUND-TRUTH TELEMETRY/i)).toBeInTheDocument();
    expect(await screen.findByText("Executive summary for 127.0.0.1.")).toBeInTheDocument();

    renderAt("/archive");
    expect(await screen.findByText("PHASE 2 SCANNED")).toBeInTheDocument();

    renderAt("/attack-paths");
    expect(await screen.findByTestId("cytoscape-canvas")).toBeInTheDocument();
    expect(await screen.findByText(/DOTTED VERMILION: HYPOTHETICAL/i)).toBeInTheDocument();
  });

  it("renders editorial empty state when no scans exist", async () => {
    useAtlasStore.setState({ activeScanId: null, inspector: null, mobileNavOpen: false });
    vi.stubGlobal("fetch", buildFetchMock(true));
    renderAt("/");
    expect(await screen.findByText("EMPTY ARCHIVE")).toBeInTheDocument();
  });
});
