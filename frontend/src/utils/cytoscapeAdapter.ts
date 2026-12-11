import type { ElementDefinition } from "cytoscape";
import type {
  GraphEdge,
  GraphNode,
  GraphNodeType,
  RelationshipStatus,
  SerializedGraph,
} from "../types/api";

export interface GraphFilterOptions {
  searchQuery: string;
  nodeTypes: Set<GraphNodeType>;
  severities: Set<string>;
  relationshipStatuses: Set<RelationshipStatus>;
}

export function extractNodeSeverity(node: GraphNode): string | null {
  const props = node.properties || {};
  const raw =
    props.phase3_risk_priority ??
    props.severity ??
    props.cvss_severity ??
    null;
  return typeof raw === "string" && raw.trim() ? raw.trim() : null;
}

export function toCytoscapeElements(
  graph: SerializedGraph,
  filters?: GraphFilterOptions,
): ElementDefinition[] {
  const query = filters?.searchQuery.trim().toLowerCase() ?? "";

  const matchedNodes = graph.nodes.filter((node) => {
    if (filters && filters.nodeTypes.size > 0 && !filters.nodeTypes.has(node.node_type)) {
      return false;
    }

    if (filters && filters.severities.size > 0) {
      const sev = extractNodeSeverity(node)?.toLowerCase() ?? "";
      // Keep structural Host/Service/AttackPath/Evidence nodes unless severity strictly excludes findings
      const isWeakness =
        node.node_type === "Vulnerability" || node.node_type === "Misconfiguration";
      if (isWeakness && !filters.severities.has(sev)) {
        return false;
      }
    }

    if (query) {
      const ipProp = String(node.properties?.ip_address ?? node.properties?.host_ip ?? "").toLowerCase();
      const cveProp = String(node.properties?.cve_id ?? "").toLowerCase();
      const labelMatch = node.label.toLowerCase().includes(query);
      const idMatch = node.node_id.toLowerCase().includes(query);
      if (!labelMatch && !idMatch && !ipProp.includes(query) && !cveProp.includes(query)) {
        return false;
      }
    }

    return true;
  });

  const visibleNodeIds = new Set(matchedNodes.map((n) => n.node_id));

  const matchedEdges: GraphEdge[] = graph.edges.filter((edge) => {
    if (!visibleNodeIds.has(edge.source_node_id) || !visibleNodeIds.has(edge.target_node_id)) {
      return false;
    }
    if (
      filters &&
      filters.relationshipStatuses.size > 0 &&
      !filters.relationshipStatuses.has(edge.relationship_status)
    ) {
      return false;
    }
    return true;
  });

  const nodeElements: ElementDefinition[] = matchedNodes.map((node) => ({
    group: "nodes",
    data: {
      id: node.node_id,
      label: node.label,
      nodeType: node.node_type,
      scanId: node.scan_id,
      source: node.source,
      confidence: node.confidence ?? "medium",
      severity: extractNodeSeverity(node)?.toLowerCase() ?? "none",
      knownExploited: Boolean(node.properties?.known_exploited),
      rawNode: node,
    },
  }));

  const edgeElements: ElementDefinition[] = matchedEdges.map((edge) => ({
    group: "edges",
    data: {
      id: edge.relationship_id,
      source: edge.source_node_id,
      target: edge.target_node_id,
      label: edge.relationship_type,
      relationshipType: edge.relationship_type,
      relationshipStatus: edge.relationship_status,
      confidence: edge.confidence,
      explanation: edge.explanation,
      evidenceCount: edge.evidence_references.length,
      rawEdge: edge,
    },
  }));

  return [...nodeElements, ...edgeElements];
}
