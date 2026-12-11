import { describe, expect, it } from "vitest";
import { toCytoscapeElements } from "../utils/cytoscapeAdapter";
import type { SerializedGraph } from "../types/api";

const SAMPLE_GRAPH: SerializedGraph = {
  scan_id: "11111111-2222-3333-4444-555555555555",
  graph_type: "directed_multigraph",
  created_at: "2026-12-10T12:00:00+00:00",
  nodes: [
    {
      node_id: "HOST:127.0.0.1",
      node_type: "Host",
      label: "127.0.0.1",
      scan_id: "11111111-2222-3333-4444-555555555555",
      properties: { ip_address: "127.0.0.1" },
      created_at: "2026-12-10T12:00:00+00:00",
      source: "Nmap",
      confidence: "high",
    },
    {
      node_id: "SERVICE:127.0.0.1:80:tcp",
      node_type: "Service",
      label: "80/tcp (http)",
      scan_id: "11111111-2222-3333-4444-555555555555",
      properties: { host_ip: "127.0.0.1", port: 80 },
      created_at: "2026-12-10T12:00:00+00:00",
      source: "Nmap",
      confidence: "high",
    },
    {
      node_id: "CVE:CVE-2024-38476",
      node_type: "Vulnerability",
      label: "CVE-2024-38476",
      scan_id: "11111111-2222-3333-4444-555555555555",
      properties: { cve_id: "CVE-2024-38476", phase3_risk_priority: "Critical", known_exploited: true },
      created_at: "2026-12-10T12:00:00+00:00",
      source: "NVD",
      confidence: "medium",
    },
  ],
  edges: [
    {
      relationship_id: "REL:1",
      source_node_id: "HOST:127.0.0.1",
      target_node_id: "SERVICE:127.0.0.1:80:tcp",
      relationship_type: "HOSTS",
      relationship_status: "observed",
      source: "Nmap",
      evidence_references: [],
      confidence: "high",
      explanation: "Host hosts service",
      scan_id: "11111111-2222-3333-4444-555555555555",
      properties: {},
    },
    {
      relationship_id: "REL:2",
      source_node_id: "SERVICE:127.0.0.1:80:tcp",
      target_node_id: "CVE:CVE-2024-38476",
      relationship_type: "HAS_VULNERABILITY",
      relationship_status: "hypothetical",
      source: "Phase3",
      evidence_references: [],
      confidence: "low",
      explanation: "Potential CVE match",
      scan_id: "11111111-2222-3333-4444-555555555555",
      properties: {},
    },
  ],
  statistics: {
    total_nodes: 3,
    total_edges: 2,
    hosts: 1,
    services: 1,
    vulnerabilities: 1,
    misconfigurations: 0,
    attack_paths: 0,
    evidence: 0,
  },
  validation_warnings: [],
};

describe("toCytoscapeElements", () => {
  it("maps SerializedGraph nodes and edges accurately", () => {
    const elements = toCytoscapeElements(SAMPLE_GRAPH);
    expect(elements).toHaveLength(5);
    const vulnNode = elements.find((e) => e.data?.id === "CVE:CVE-2024-38476");
    expect(vulnNode?.data?.nodeType).toBe("Vulnerability");
    expect(vulnNode?.data?.knownExploited).toBe(true);
  });

  it("filters nodes by search query and drops dangling edges", () => {
    const filtered = toCytoscapeElements(SAMPLE_GRAPH, {
      searchQuery: "CVE-2024-38476",
      nodeTypes: new Set(),
      severities: new Set(),
      relationshipStatuses: new Set(),
    });
    expect(filtered).toHaveLength(1);
    expect(filtered[0].data?.id).toBe("CVE:CVE-2024-38476");
  });

  it("filters edges by relationship status", () => {
    const filtered = toCytoscapeElements(SAMPLE_GRAPH, {
      searchQuery: "",
      nodeTypes: new Set(),
      severities: new Set(),
      relationshipStatuses: new Set(["hypothetical"]),
    });
    const edges = filtered.filter((e) => e.group === "edges");
    expect(edges).toHaveLength(1);
    expect(edges[0].data?.id).toBe("REL:2");
  });
});
