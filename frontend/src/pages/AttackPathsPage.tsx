import { useEffect, useMemo, useRef, useState } from "react";
import cytoscape, { type Core } from "cytoscape";
import { Download, Focus, Maximize2, RotateCcw, ZoomIn, ZoomOut } from "lucide-react";
import {
  useBuildGraphMutation,
  useGraphDetail,
  useGraphPaths,
} from "../hooks/useAtlasQueries";
import { useAtlasStore } from "../store/useAtlasStore";
import type { GraphNodeType, RelationshipStatus } from "../types/api";
import { toCytoscapeElements } from "../utils/cytoscapeAdapter";
import { ApiError } from "../api/client";

const ALL_NODE_TYPES: GraphNodeType[] = [
  "Host",
  "Service",
  "Vulnerability",
  "Misconfiguration",
  "AttackPath",
  "Evidence",
];

const ALL_REL_STATUSES: RelationshipStatus[] = [
  "observed",
  "evidence_supported",
  "inferred",
  "hypothetical",
  "requires_validation",
];

export function AttackPathsPage() {
  const activeScanId = useAtlasStore((s) => s.activeScanId);
  const setInspector = useAtlasStore((s) => s.setInspector);

  const { data: graph, isLoading, error } = useGraphDetail(activeScanId);
  const { data: pathsData } = useGraphPaths(activeScanId);
  const buildGraph = useBuildGraphMutation();

  const containerRef = useRef<HTMLDivElement>(null);
  const cyRef = useRef<Core | null>(null);

  const [layoutName, setLayoutName] = useState<"breadthfirst" | "cose" | "circle" | "concentric" | "grid">("breadthfirst");
  const [searchQuery, setSearchQuery] = useState("");
  const [selectedNodeTypes, setSelectedNodeTypes] = useState<Set<GraphNodeType>>(new Set());
  const [selectedSeverities, setSelectedSeverities] = useState<Set<string>>(new Set());
  const [selectedRelStatuses, setSelectedRelStatuses] = useState<Set<RelationshipStatus>>(new Set());
  const [selectedPathId, setSelectedPathId] = useState<string>("");
  const [focusedNodeId, setFocusedNodeId] = useState<string | null>(null);

  const elements = useMemo(() => {
    if (!graph) return [];
    return toCytoscapeElements(graph, {
      searchQuery,
      nodeTypes: selectedNodeTypes,
      severities: selectedSeverities,
      relationshipStatuses: selectedRelStatuses,
    });
  }, [graph, searchQuery, selectedNodeTypes, selectedSeverities, selectedRelStatuses]);

  useEffect(() => {
    if (!containerRef.current || !graph) return;

    const cy = cytoscape({
      container: containerRef.current,
      elements,
      style: [
        {
          selector: "node",
          style: {
            label: "data(label)",
            color: "#F1EEE6",
            "font-family": "IBM Plex Mono, monospace",
            "font-size": "10px",
            "text-valign": "bottom",
            "text-margin-y": 6,
            "text-wrap": "ellipsis",
            "text-max-width": "120px",
            width: 28,
            height: 28,
            "border-width": 1.5,
            "border-color": "#171816",
            "background-color": "#96968E",
          },
        },
        {
          selector: 'node[nodeType="Host"]',
          style: {
            shape: "hexagon",
            "background-color": "#F1EEE6",
            "border-color": "#4257D6",
            width: 40,
            height: 40,
          },
        },
        {
          selector: 'node[nodeType="Service"]',
          style: {
            shape: "round-tag",
            "background-color": "#4257D6",
            width: 30,
            height: 26,
          },
        },
        {
          selector: 'node[nodeType="Vulnerability"]',
          style: {
            shape: "triangle",
            "background-color": "#F0523A",
            width: 34,
            height: 34,
          },
        },
        {
          selector: 'node[nodeType="Misconfiguration"]',
          style: {
            shape: "diamond",
            "background-color": "#E8A838",
            width: 32,
            height: 32,
          },
        },
        {
          selector: 'node[nodeType="AttackPath"]',
          style: {
            shape: "star",
            "background-color": "#C8ED69",
            "border-color": "#F1EEE6",
            width: 38,
            height: 38,
          },
        },
        {
          selector: 'node[nodeType="Evidence"]',
          style: {
            shape: "rectangle",
            "background-color": "#555750",
            width: 22,
            height: 22,
          },
        },
        {
          selector: "edge",
          style: {
            width: 1.5,
            "curve-style": "bezier",
            "target-arrow-shape": "triangle",
            "target-arrow-color": "rgba(241, 238, 230, 0.45)",
            "line-color": "rgba(241, 238, 230, 0.35)",
            "line-style": "solid",
          },
        },
        {
          selector: 'edge[relationshipStatus="evidence_supported"]',
          style: {
            width: 2.5,
            "line-color": "#4257D6",
            "target-arrow-color": "#4257D6",
          },
        },
        {
          selector: 'edge[relationshipStatus="inferred"]',
          style: {
            "line-style": "dashed",
            "line-color": "#96968E",
          },
        },
        {
          selector: 'edge[relationshipStatus="hypothetical"]',
          style: {
            "line-style": "dotted",
            "line-color": "#F0523A",
            "target-arrow-color": "#F0523A",
          },
        },
        {
          selector: 'edge[relationshipStatus="requires_validation"]',
          style: {
            "line-style": "dashed",
            "line-color": "#E8A838",
            "target-arrow-color": "#E8A838",
          },
        },
        {
          selector: ".highlighted",
          style: {
            "border-width": 3,
            "border-color": "#C8ED69",
            "line-color": "#C8ED69",
            "target-arrow-color": "#C8ED69",
            width: 3,
          },
        },
        {
          selector: ".dimmed",
          style: {
            opacity: 0.22,
          },
        },
      ],
      layout: {
        name: layoutName,
        directed: true,
        padding: 36,
      } as cytoscape.LayoutOptions,
    });

    cy.on("tap", "node", (evt) => {
      const data = evt.target.data();
      setFocusedNodeId(data.id);
      setInspector({ kind: "graph-node", data: data.rawNode });
      cy.elements().removeClass("highlighted dimmed");
      const neighborhood = evt.target.closedNeighborhood();
      cy.elements().difference(neighborhood).addClass("dimmed");
      neighborhood.addClass("highlighted");
    });

    cy.on("tap", "edge", (evt) => {
      const data = evt.target.data();
      setInspector({ kind: "graph-edge", data: data.rawEdge });
    });

    cy.on("tap", (evt) => {
      if (evt.target === cy) {
        cy.elements().removeClass("highlighted dimmed");
        setFocusedNodeId(null);
      }
    });

    cyRef.current = cy;
    return () => {
      cy.destroy();
      cyRef.current = null;
    };
  }, [graph, elements, layoutName, setInspector]);

  // Highlight selected attack path in Cytoscape
  useEffect(() => {
    const cy = cyRef.current;
    if (!cy) return;
    cy.elements().removeClass("highlighted dimmed");
    if (!selectedPathId || !pathsData) return;

    const match = pathsData.paths.find((p) => p.path_id === selectedPathId);
    if (!match) return;

    const targetIds = new Set([match.attack_path_node_id, ...match.resolved_node_ids]);
    const relIds = new Set(match.resolved_relationship_ids);

    const matchedCollection = cy.elements().filter((el) => {
      const id = el.id();
      return targetIds.has(id) || relIds.has(id);
    });
    cy.elements().difference(matchedCollection).addClass("dimmed");
    matchedCollection.addClass("highlighted");
  }, [selectedPathId, pathsData]);

  const toggleNodeType = (t: GraphNodeType) => {
    setSelectedNodeTypes((prev) => {
      const next = new Set(prev);
      if (next.has(t)) next.delete(t);
      else next.add(t);
      return next;
    });
  };

  const toggleSeverity = (sev: string) => {
    setSelectedSeverities((prev) => {
      const next = new Set(prev);
      if (next.has(sev)) next.delete(sev);
      else next.add(sev);
      return next;
    });
  };

  const toggleRelStatus = (st: RelationshipStatus) => {
    setSelectedRelStatuses((prev) => {
      const next = new Set(prev);
      if (next.has(st)) next.delete(st);
      else next.add(st);
      return next;
    });
  };

  const handleExportJson = () => {
    if (!graph) return;
    const blob = new Blob([JSON.stringify(graph, null, 2)], { type: "application/json" });
    const url = URL.createObjectURL(blob);
    const link = document.createElement("a");
    link.href = url;
    link.download = `cyber-atlas-graph-${graph.scan_id}.json`;
    link.click();
    URL.revokeObjectURL(url);
  };

  const handleFocusSelected = () => {
    const cy = cyRef.current;
    if (!cy || !focusedNodeId) return;
    const node = cy.getElementById(focusedNodeId);
    if (node.length) {
      cy.animate({ center: { eles: node }, zoom: 1.6 }, { duration: 250 });
    }
  };

  const handleExpandNeighborhood = () => {
    const cy = cyRef.current;
    if (!cy || !focusedNodeId) return;
    const node = cy.getElementById(focusedNodeId);
    if (!node.length) return;
    const hood = node.closedNeighborhood().closedNeighborhood();
    cy.elements().removeClass("highlighted dimmed");
    cy.elements().difference(hood).addClass("dimmed");
    hood.addClass("highlighted");
  };

  const buildErr =
    buildGraph.error instanceof ApiError
      ? `${buildGraph.error.status}: ${buildGraph.error.detail}`
      : buildGraph.error?.message;

  return (
    <div
      className="topology-grid-bg"
      style={{
        position: "relative",
        flex: 1,
        minHeight: "calc(100vh - var(--topbar-height) - var(--statusbar-height))",
        display: "flex",
        flexDirection: "column",
        color: "var(--ink-on-dark)",
      }}
    >
      {/* Floating Cartography Toolbar */}
      <div
        style={{
          zIndex: 15,
          padding: "14px 20px",
          borderBottom: "1px solid var(--rule-dark-hairline)",
          background: "rgba(23, 24, 22, 0.9)",
          display: "flex",
          flexDirection: "column",
          gap: "10px",
        }}
      >
        <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", flexWrap: "wrap", gap: "10px" }}>
          <div>
            <div className="mono" style={{ fontSize: "11px", color: "var(--ink-on-dark-muted)" }}>
              05 // ATTACK-PATH EXPLORER · CYTOSCAPE CARTOGRAPHY
            </div>
            <div className="mono" style={{ fontSize: "13px", marginTop: "2px" }}>
              {graph
                ? `${graph.statistics.total_nodes} NODES · ${graph.statistics.total_edges} EDGES`
                : "NO GRAPH BUILT FOR ACTIVE SCAN"}
            </div>
            <div className="mono" style={{ fontSize: "10px", color: "var(--ink-on-dark-muted)", marginTop: "3px" }}>
              EDGE SEMANTICS — SOLID: OBSERVED / EVIDENCE · DASHED BLUE: REQUIRES VALIDATION · DASHED GREY: INFERRED · DOTTED VERMILION: HYPOTHETICAL
            </div>
          </div>

          <div style={{ display: "flex", gap: "8px", flexWrap: "wrap", alignItems: "center" }}>
            <button
              type="button"
              className="ca-btn ca-btn-primary"
              disabled={!activeScanId || buildGraph.isPending}
              onClick={() => activeScanId && buildGraph.mutate(activeScanId)}
            >
              {buildGraph.isPending ? "BUILDING GRAPH..." : "BUILD / SYNC NEO4J GRAPH"}
            </button>

            <select
              className="ca-select"
              value={layoutName}
              onChange={(e) => setLayoutName(e.target.value as typeof layoutName)}
              aria-label="Graph layout algorithm"
            >
              <option value="breadthfirst">Layout: Breadthfirst</option>
              <option value="cose">Layout: Force (CoSE)</option>
              <option value="concentric">Layout: Concentric</option>
              <option value="circle">Layout: Circle</option>
              <option value="grid">Layout: Grid</option>
            </select>

            <button
              type="button"
              className="ca-btn ca-btn-dark"
              onClick={() => cyRef.current?.zoom((cyRef.current.zoom() || 1) * 1.2)}
              aria-label="Zoom in"
            >
              <ZoomIn size={14} />
            </button>
            <button
              type="button"
              className="ca-btn ca-btn-dark"
              onClick={() => cyRef.current?.zoom((cyRef.current.zoom() || 1) * 0.8)}
              aria-label="Zoom out"
            >
              <ZoomOut size={14} />
            </button>
            <button
              type="button"
              className="ca-btn ca-btn-dark"
              onClick={() => cyRef.current?.fit(undefined, 32)}
              aria-label="Fit graph"
            >
              <Maximize2 size={14} /> Fit
            </button>
            <button
              type="button"
              className="ca-btn ca-btn-dark"
              disabled={!focusedNodeId}
              onClick={handleFocusSelected}
              aria-label="Focus selected node"
            >
              <Focus size={14} /> Focus
            </button>
            <button
              type="button"
              className="ca-btn ca-btn-dark"
              disabled={!focusedNodeId}
              onClick={handleExpandNeighborhood}
            >
              Expand 2-Hop
            </button>
            <button
              type="button"
              className="ca-btn ca-btn-dark"
              onClick={() => {
                setSearchQuery("");
                setSelectedNodeTypes(new Set());
                setSelectedSeverities(new Set());
                setSelectedRelStatuses(new Set());
                setSelectedPathId("");
                cyRef.current?.elements().removeClass("highlighted dimmed");
                cyRef.current?.layout({ name: layoutName, padding: 36 } as cytoscape.LayoutOptions).run();
              }}
            >
              <RotateCcw size={14} /> Reset
            </button>
            <button
              type="button"
              className="ca-btn ca-btn-dark"
              disabled={!graph}
              onClick={handleExportJson}
            >
              <Download size={14} /> Export JSON
            </button>
          </div>
        </div>

        {/* Search, Path Highlight & Filter Bar */}
        <div style={{ display: "flex", gap: "10px", flexWrap: "wrap", alignItems: "center" }}>
          <input
            type="text"
            className="ca-input"
            placeholder="Search Host IP or CVE..."
            value={searchQuery}
            onChange={(e) => setSearchQuery(e.target.value)}
            style={{ width: "210px" }}
          />

          <select
            className="ca-select"
            value={selectedPathId}
            onChange={(e) => setSelectedPathId(e.target.value)}
            aria-label="Highlight attack path"
          >
            <option value="">Highlight Path: None</option>
            {pathsData?.paths.map((p) => (
              <option key={p.path_id} value={p.path_id}>
                {p.path_id}: {p.title}
              </option>
            ))}
          </select>

          <div style={{ display: "flex", gap: "4px", flexWrap: "wrap" }}>
            {ALL_NODE_TYPES.map((nt) => (
              <button
                key={nt}
                type="button"
                className={`ca-btn ca-btn-dark ${selectedNodeTypes.has(nt) ? "ca-btn-accent" : ""}`}
                style={{ minHeight: "28px", padding: "3px 8px", fontSize: "11px" }}
                onClick={() => toggleNodeType(nt)}
              >
                {nt}
              </button>
            ))}
          </div>

          <div style={{ display: "flex", gap: "4px", flexWrap: "wrap" }}>
            {["critical", "high", "medium", "low"].map((sev) => (
              <button
                key={sev}
                type="button"
                className={`ca-btn ca-btn-dark ${selectedSeverities.has(sev) ? "ca-btn-primary" : ""}`}
                style={{ minHeight: "28px", padding: "3px 8px", fontSize: "11px" }}
                onClick={() => toggleSeverity(sev)}
              >
                {sev.toUpperCase()}
              </button>
            ))}
          </div>

          <div style={{ display: "flex", gap: "4px", flexWrap: "wrap" }}>
            {ALL_REL_STATUSES.map((st) => (
              <button
                key={st}
                type="button"
                className={`ca-btn ca-btn-dark ${selectedRelStatuses.has(st) ? "ca-btn-accent" : ""}`}
                style={{ minHeight: "28px", padding: "3px 8px", fontSize: "11px" }}
                onClick={() => toggleRelStatus(st)}
              >
                {st}
              </button>
            ))}
          </div>
        </div>

        {buildErr && (
          <div role="alert" className="mono" style={{ fontSize: "12px", color: "var(--ca-vermilion)" }}>
            GRAPH BUILD ERROR: {buildErr}
          </div>
        )}
      </div>

      {/* Main Cytoscape Canvas */}
      <div style={{ position: "relative", flex: 1, minHeight: "520px" }}>
        {isLoading && (
          <div className="mono" style={{ padding: "32px" }}>
            Loading serialized knowledge graph...
          </div>
        )}

        {!isLoading && (!graph || error) && (
          <div style={{ padding: "48px 32px", maxWidth: "56ch" }}>
            <div className="mono" style={{ fontSize: "11px", color: "var(--ink-on-dark-muted)" }}>
              CARTOGRAPHY STANDBY
            </div>
            <h2 style={{ fontSize: "24px", marginTop: "8px", color: "var(--ink-on-dark)" }}>
              No Phase 5 Graph Exported for Active Scan
            </h2>
            <p style={{ marginTop: "10px", color: "var(--ink-on-dark-muted)" }}>
              Ensure Phase 2 scan, Phase 3 vulnerability analysis, and Phase 4 reasoning artifacts
              exist, then click <strong>BUILD / SYNC NEO4J GRAPH</strong> to render the full
              Cytoscape topology.
            </p>
          </div>
        )}

        <div
          ref={containerRef}
          data-testid="cytoscape-canvas"
          style={{
            width: "100%",
            height: "100%",
            minHeight: "520px",
            display: graph ? "block" : "none",
          }}
        />
      </div>
    </div>
  );
}
