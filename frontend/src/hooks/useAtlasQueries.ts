import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { atlasApi } from "../api/client";

export function useSystemTelemetry() {
  const health = useQuery({
    queryKey: ["health"],
    queryFn: atlasApi.getHealth,
    retry: false,
    refetchInterval: 30000,
  });

  const readiness = useQuery({
    queryKey: ["readiness"],
    queryFn: atlasApi.getReadiness,
    retry: false,
    refetchInterval: 30000,
  });

  const graphHealth = useQuery({
    queryKey: ["graph-health"],
    queryFn: atlasApi.getGraphHealth,
    retry: false,
    refetchInterval: 30000,
  });

  return { health, readiness, graphHealth };
}

export function useScansList() {
  return useQuery({
    queryKey: ["scans"],
    queryFn: atlasApi.listScans,
    retry: false,
  });
}

export function useScanDetail(scanId: string | null) {
  return useQuery({
    queryKey: ["scan", scanId],
    queryFn: () => atlasApi.getScan(scanId!),
    enabled: Boolean(scanId),
    retry: false,
  });
}

export function useAnalysesList() {
  return useQuery({
    queryKey: ["analyses"],
    queryFn: atlasApi.listAnalyses,
    retry: false,
  });
}

export function useAnalysisDetail(scanId: string | null) {
  return useQuery({
    queryKey: ["analysis", scanId],
    queryFn: () => atlasApi.getAnalysis(scanId!),
    enabled: Boolean(scanId),
    retry: false,
  });
}

export function useReasoningList() {
  return useQuery({
    queryKey: ["reasonings"],
    queryFn: atlasApi.listReasoning,
    retry: false,
  });
}

export function useReasoningDetail(scanId: string | null) {
  return useQuery({
    queryKey: ["reasoning", scanId],
    queryFn: () => atlasApi.getReasoning(scanId!),
    enabled: Boolean(scanId),
    retry: false,
  });
}

export function useReasoningJobs(scanId: string | null) {
  return useQuery({
    queryKey: ["reasoning-jobs", scanId],
    queryFn: () => atlasApi.listReasoningJobs(scanId),
    enabled: Boolean(scanId),
    retry: false,
  });
}

export function useReasoningJobStatus(jobId: string | null) {
  return useQuery({
    queryKey: ["reasoning-job", jobId],
    queryFn: () => atlasApi.getReasoningJobStatus(jobId!),
    enabled: Boolean(jobId),
    retry: false,
    refetchInterval: (query) => {
      const status = query.state.data?.status;
      return status === "queued" || status === "running" ? 1500 : false;
    },
  });
}

export function useGraphDetail(scanId: string | null) {
  return useQuery({
    queryKey: ["graph", scanId],
    queryFn: () => atlasApi.getGraph(scanId!),
    enabled: Boolean(scanId),
    retry: false,
  });
}

export function useGraphPaths(scanId: string | null) {
  return useQuery({
    queryKey: ["graph-paths", scanId],
    queryFn: () => atlasApi.getGraphPaths(scanId!),
    enabled: Boolean(scanId),
    retry: false,
  });
}

export function useRunScanMutation() {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: (target: string) => atlasApi.runScan(target),
    onSuccess: (scan) => {
      qc.invalidateQueries({ queryKey: ["scans"] });
      qc.setQueryData(["scan", scan.scan_id], scan);
    },
  });
}

export function useRunAnalysisMutation() {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: (scanId: string) => atlasApi.runAnalysis(scanId),
    onSuccess: (analysis) => {
      qc.invalidateQueries({ queryKey: ["analyses"] });
      qc.setQueryData(["analysis", analysis.scan_id], analysis);
    },
  });
}

export function useSubmitReasoningJobMutation() {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: (scanId: string) => atlasApi.submitReasoningJob(scanId),
    onSuccess: (_res, scanId) => {
      qc.invalidateQueries({ queryKey: ["reasoning-jobs", scanId] });
    },
  });
}

export function useRunReasoningMutation() {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: (scanId: string) => atlasApi.runReasoning(scanId),
    onSuccess: (reasoning) => {
      qc.invalidateQueries({ queryKey: ["reasonings"] });
      qc.setQueryData(["reasoning", reasoning.scan_id], reasoning);
    },
  });
}

export function useBuildGraphMutation() {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: (scanId: string) => atlasApi.buildGraph(scanId),
    onSuccess: (_res, scanId) => {
      qc.invalidateQueries({ queryKey: ["graph", scanId] });
      qc.invalidateQueries({ queryKey: ["graph-paths", scanId] });
    },
  });
}
