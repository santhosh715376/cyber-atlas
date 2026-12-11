import type { SerializedGraph } from "../types/api";

interface TopologyPreviewProps {
  graph: SerializedGraph | undefined;
  onOpenExplorer: () => void;
}

const NODE_COLORS: Record<string, string> = {
  Host: "#F1EEE6",
  Service: "#4257D6",
  Vulnerability: "#F0523A",
  Misconfiguration: "#E8A838",
  AttackPath: "#C8ED69",
  Evidence: "#96968E",
};

export function TopologyPreview({ graph, onOpenExplorer }: TopologyPreviewProps) {
  if (!graph || graph.nodes.length === 0) {
    return (
      <div
        className="ed-panel-dark topology-grid-bg"
        style={{
          minHeight: "280px",
          display: "flex",
          flexDirection: "column",
          justifyContent: "space-between",
        }}
      >
        <div className="mono" style={{ fontSize: "11px", color: "var(--ink-on-dark-muted)" }}>
          TOPOLOGY PREVIEW // NO GRAPH PERSISTED FOR ACTIVE SCAN
        </div>
        <div>
          <p style={{ color: "var(--ink-on-dark)", maxWidth: "42ch", marginBottom: "16px" }}>
            Run reconnaissance, vulnerability intelligence, and LangGraph reasoning, then build the
            Phase 5 knowledge graph to preview spatial topology here.
          </p>
          <button type="button" className="ca-btn ca-btn-dark" onClick={onOpenExplorer}>
            OPEN ATTACK-PATH EXPLORER
          </button>
        </div>
      </div>
    );
  }

  const previewNodes = graph.nodes.slice(0, 18);
  const width = 540;
  const height = 260;
  const cx = width / 2;
  const cy = height / 2;
  const radius = 92;

  const positions = new Map<string, { x: number; y: number }>();
  previewNodes.forEach((node, idx) => {
    const angle = (idx / previewNodes.length) * Math.PI * 2 - Math.PI / 2;
    const r = node.node_type === "Host" ? radius * 0.42 : radius;
    positions.set(node.node_id, {
      x: cx + Math.cos(angle) * r * 1.45,
      y: cy + Math.sin(angle) * r,
    });
  });

  const previewEdges = graph.edges.filter(
    (e) => positions.has(e.source_node_id) && positions.has(e.target_node_id),
  );

  return (
    <div className="ed-panel-dark topology-grid-bg" style={{ display: "flex", flexDirection: "column", gap: "12px" }}>
      <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center" }}>
        <span className="mono" style={{ fontSize: "11px", color: "var(--ink-on-dark-muted)" }}>
          LIVE TOPOLOGY // {graph.statistics.total_nodes} NODES · {graph.statistics.total_edges} EDGES
        </span>
        <button
          type="button"
          className="ca-btn ca-btn-dark"
          style={{ minHeight: "30px", padding: "4px 10px" }}
          onClick={onOpenExplorer}
        >
          FULL CARTOGRAPHY
        </button>
      </div>

      <svg
        viewBox={`0 0 ${width} ${height}`}
        style={{ width: "100%", height: "230px", display: "block" }}
        role="img"
        aria-label="Network topology preview"
      >
        {previewEdges.map((edge) => {
          const src = positions.get(edge.source_node_id)!;
          const dst = positions.get(edge.target_node_id)!;
          const isHypothetical = edge.relationship_status === "hypothetical";
          return (
            <line
              key={edge.relationship_id}
              x1={src.x}
              y1={src.y}
              x2={dst.x}
              y2={dst.y}
              stroke={isHypothetical ? "#F0523A" : "rgba(241, 238, 230, 0.28)"}
              strokeWidth={isHypothetical ? 1.5 : 1}
              strokeDasharray={isHypothetical ? "3 4" : undefined}
            />
          );
        })}

        {previewNodes.map((node) => {
          const pos = positions.get(node.node_id)!;
          const fill = NODE_COLORS[node.node_type] ?? "#96968E";
          return (
            <g key={node.node_id}>
              <circle cx={pos.x} cy={pos.y} r={node.node_type === "Host" ? 8 : 5} fill={fill} />
              <text
                x={pos.x + 10}
                y={pos.y + 3}
                fill="#F1EEE6"
                fontSize="9"
                fontFamily="IBM Plex Mono, monospace"
              >
                {node.label.slice(0, 18)}
              </text>
            </g>
          );
        })}
      </svg>
    </div>
  );
}
