import { create } from "zustand";
import type {
  AnalyzedAttackPath,
  GraphEdge,
  GraphNode,
  MisconfigurationFinding,
  NormalizedHost,
  VulnerabilityFinding,
} from "../types/api";

export type InspectorSelection =
  | { kind: "host"; data: NormalizedHost }
  | { kind: "vulnerability"; data: VulnerabilityFinding }
  | { kind: "misconfiguration"; data: MisconfigurationFinding }
  | { kind: "graph-node"; data: GraphNode }
  | { kind: "graph-edge"; data: GraphEdge }
  | { kind: "attack-path"; data: AnalyzedAttackPath }
  | null;

interface AtlasState {
  activeScanId: string | null;
  inspector: InspectorSelection;
  mobileNavOpen: boolean;
  setActiveScanId: (scanId: string | null) => void;
  setInspector: (selection: InspectorSelection) => void;
  clearInspector: () => void;
  setMobileNavOpen: (open: boolean) => void;
}

export const useAtlasStore = create<AtlasState>((set) => ({
  activeScanId: null,
  inspector: null,
  mobileNavOpen: false,
  setActiveScanId: (scanId) => set({ activeScanId: scanId, inspector: null }),
  setInspector: (selection) => set({ inspector: selection }),
  clearInspector: () => set({ inspector: null }),
  setMobileNavOpen: (open) => set({ mobileNavOpen: open }),
}));
