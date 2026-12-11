export type SeverityLevel = "Critical" | "High" | "Medium" | "Low" | "Informational";

export type RelationshipStatus =
  | "observed"
  | "evidence_supported"
  | "inferred"
  | "hypothetical"
  | "requires_validation";

export type GraphNodeType =
  | "Host"
  | "Service"
  | "Vulnerability"
  | "Misconfiguration"
  | "AttackPath"
  | "Evidence";

export type GraphRelationshipType =
  | "HOSTS"
  | "EXPOSES"
  | "HAS_VULNERABILITY"
  | "HAS_MISCONFIGURATION"
  | "EVIDENCED_BY"
  | "CONTAINS_STEP"
  | "NEXT_STEP"
  | "POTENTIALLY_ENABLES"
  | "RELATED_TO";

export interface RootResponse {
  project: string;
  status: string;
  version: string;
}

export interface HealthResponse {
  status: string;
  backend: string;
}

export interface DependencyStatus {
  status: string;
  detail: string;
}

export interface OllamaDependencyStatus extends DependencyStatus {
  model: string;
  model_available: boolean;
}

export interface ReadinessResponse {
  status: string;
  ready: boolean;
  backend: string;
  dependencies: {
    neo4j: DependencyStatus;
    ollama: OllamaDependencyStatus;
  };
}

export interface AddressRecord {
  address: string;
  type: string;
}

export interface PortServiceInfo {
  port: number;
  protocol: string;
  state: string;
  service: string | null;
  product: string | null;
  version: string | null;
  extrainfo: string | null;
  method: string | null;
  confidence: number | null;
  reason: string | null;
}

export interface NormalizedHost {
  ip_address: string;
  addresses: AddressRecord[];
  hostname: string | null;
  hostnames: string[];
  status: string;
  reason: string | null;
  open_ports: PortServiceInfo[];
  ports: PortServiceInfo[];
}

export interface ScanSummary {
  total_hosts: number;
  hosts_up: number;
  total_open_ports: number;
  total_ports: number;
}

export interface ScanMetadata {
  nmap_version: string | null;
  args: string | null;
  start_time: string | null;
  completion_time: string | null;
  elapsed_seconds: number | null;
  summary_text: string | null;
}

export interface ScanResult {
  scan_id: string;
  target: string;
  scanner: string;
  scan_status: string;
  started_at: string;
  completed_at: string;
  metadata: ScanMetadata;
  hosts: NormalizedHost[];
  summary: ScanSummary;
}

export interface ScanListItem {
  scan_id: string;
  target: string;
  scan_status: string;
  started_at: string;
  completed_at: string;
  host_count: number;
  open_port_count: number;
}

export interface ScanListResponse {
  total: number;
  scans: ScanListItem[];
}

export interface CVSSMetrics {
  version: string | null;
  score: number | null;
  severity: string | null;
  vector: string | null;
}

export interface EPSSMetrics {
  score: number | null;
  percentile: number | null;
  score_date: string | null;
}

export interface KEVInformation {
  cve_id: string;
  known_exploited: boolean;
  source: string;
  vendor_project: string | null;
  product: string | null;
  vulnerability_name: string | null;
  date_added: string | null;
  short_description: string | null;
  required_action: string | null;
  due_date: string | null;
  known_ransomware_campaign_use: string | null;
  cwe_ids: string[];
}

export interface Phase3RiskAssessment {
  priority: SeverityLevel;
  score: number;
  confidence: string;
  reasons: string[];
}

export interface VulnerabilityFinding {
  finding_id: string;
  host_ip: string;
  port: number;
  protocol: string;
  service: string | null;
  product: string | null;
  version: string | null;
  cpe: string | null;
  cve_id: string;
  assessment_status: string;
  match_basis: string;
  cvss: CVSSMetrics;
  epss: EPSSMetrics;
  known_exploited: boolean;
  kev_details: KEVInformation | null;
  cwe_ids: string[];
  description: string;
  references: string[];
  published_date: string | null;
  last_modified_date: string | null;
  applicability: string[];
  evidence: string[];
  source: string;
  risk: Phase3RiskAssessment | null;
}

export interface MisconfigurationFinding {
  finding_id: string;
  rule_id: string;
  rule_name: string;
  description: string;
  severity: SeverityLevel;
  assessment_status: string;
  host_ip: string;
  port: number;
  protocol: string;
  service: string | null;
  evidence: string[];
  potential_impact: string;
  remediation: string;
  confidence: string;
  validation_requirements: string[];
  risk: Phase3RiskAssessment | null;
}

export interface CPEMapping {
  mapping_status: "matched" | "unresolved";
  cpe: string | null;
  vendor: string | null;
  product: string | null;
  version: string | null;
  match_basis: string | null;
  confidence: string;
  reason: string | null;
  original_service: string | null;
  original_product: string | null;
  original_version: string | null;
}

export interface UnresolvedServiceRecord {
  host_ip: string;
  port: number;
  protocol: string;
  service: string | null;
  product: string | null;
  version: string | null;
  assessment_status: string;
  reason: string;
}

export interface AnalysisSummary {
  total_hosts_analyzed: number;
  total_open_services: number;
  mapped_services: number;
  unresolved_services: number;
  total_vulnerabilities: number;
  known_exploited_count: number;
  total_misconfigurations: number;
  severity_breakdown: Record<string, number>;
}

export interface VulnerabilityAnalysisResult {
  analysis_id: string;
  scan_id: string;
  target: string;
  analysis_status: string;
  analyzed_at: string;
  unavailable_sources: string[];
  warnings: string[];
  cpe_mappings: CPEMapping[];
  unresolved_services: UnresolvedServiceRecord[];
  vulnerabilities: VulnerabilityFinding[];
  misconfigurations: MisconfigurationFinding[];
  summary: AnalysisSummary;
}

export interface AnalysisListItem {
  analysis_id: string;
  scan_id: string;
  target: string;
  analysis_status: string;
  analyzed_at: string;
  vulnerability_count: number;
  known_exploited_count: number;
  misconfiguration_count: number;
}

export interface AnalysisListResponse {
  total: number;
  analyses: AnalysisListItem[];
}

export interface FindingsResponse {
  scan_id: string;
  total_vulnerabilities: number;
  total_misconfigurations: number;
  vulnerabilities: VulnerabilityFinding[];
  misconfigurations: MisconfigurationFinding[];
}

export interface EvidenceReference {
  source_type: string;
  host_ip: string | null;
  port: number | null;
  cve_id: string | null;
  rule_id: string | null;
  detail: string;
}

export interface ReasoningAssumption {
  assumption_id: string;
  statement: string;
  impact_if_false: string;
  validation_step: string;
}

export interface ReconHostSummary {
  ip_address: string;
  hostname: string | null;
  status: string;
  open_ports: string[];
}

export interface ReconnaissanceSummary {
  total_hosts: number;
  hosts_up: number;
  total_open_ports?: number;
  discovered_hosts: ReconHostSummary[];
  exposed_services_summary: string;
  key_observations: string[];
  data_gaps: string[];
  evidence_references: EvidenceReference[];
}

export interface VulnerabilitySummary {
  total_vulnerabilities: number;
  known_exploited_count: number;
  total_misconfigurations: number;
  unresolved_products_count: number;
  highlighted_cves: string[];
  highlighted_misconfigurations: string[];
  summary_narrative: string;
  weakness_observations: string[];
  evidence_references: EvidenceReference[];
}

export interface AttackPathNode {
  node_id: string;
  node_type: string;
  label: string;
  host_ip: string | null;
  port: number | null;
  cve_id: string | null;
}

export interface AttackPathRelationship {
  source_node: string;
  target_node: string;
  relationship_type: string;
  relationship_status: RelationshipStatus;
  evidence_references: EvidenceReference[];
  confidence: string;
  explanation: string;
}

export interface AttackPathCandidate {
  path_id: string;
  title: string;
  starting_asset: string;
  intermediate_assets: string[];
  target_asset: string | null;
  relevant_services: string[];
  relevant_cves: string[];
  relevant_misconfigurations: string[];
  nodes: AttackPathNode[];
  relationships: AttackPathRelationship[];
  supporting_evidence: EvidenceReference[];
  required_assumptions: ReasoningAssumption[];
  missing_evidence: string[];
  reachability_status: string;
  confidence: string;
  validation_requirements: string[];
  potential_impact: string;
  is_hypothesis: boolean;
}

export interface AgentRiskAssessment {
  target_id: string;
  target_type: string;
  risk_score: number;
  risk_category: SeverityLevel;
  priority: string;
  phase3_reference_score: number | null;
  evidence_quality: string;
  relationship_confidence: string;
  explanation: string;
  recommended_remediation: string[];
}

export interface SecurityReport {
  verified_statistics?: Record<string, unknown>;
  factual_summary?: string;
  llm_narrative_warnings?: string[];
  executive_summary: string;
  reconnaissance_summary: string;
  vulnerability_summary: string;
  misconfiguration_summary: string;
  attack_path_findings: string[];
  risk_prioritization_summary: string;
  evidence: EvidenceReference[];
  assumptions: ReasoningAssumption[];
  recommended_remediation: string[];
  assessment_limitations: string[];
}

export type JobStatus =
  | "queued"
  | "running"
  | "completed"
  | "partial"
  | "failed"
  | "interrupted";

export interface ReasoningJobRecord {
  job_id: string;
  scan_id: string;
  status: JobStatus;
  current_stage: string | null;
  stage_statuses: Record<string, string>;
  created_at: string;
  started_at: string | null;
  completed_at: string | null;
  reasoning_id: string | null;
  error: string | null;
  error_type: string | null;
  validation_warnings: string[];
  model: string | null;
  resumable: boolean;
}

export interface ReasoningJobSubmitResponse {
  job_id: string;
  scan_id: string;
  status: JobStatus;
  status_url: string;
  result_url: string;
  message: string;
}

export interface ReasoningJobListResponse {
  total: number;
  jobs: ReasoningJobRecord[];
}

export interface SecurityReasoningResult {
  reasoning_id: string;
  scan_id: string;
  target: string;
  execution_status: string;
  executed_at: string;
  model_info: Record<string, unknown>;
  reconnaissance_summary: ReconnaissanceSummary | null;
  vulnerability_summary: VulnerabilitySummary | null;
  attack_path_candidates: AttackPathCandidate[];
  risk_assessments: AgentRiskAssessment[];
  security_report: SecurityReport | null;
  validation_warnings: string[];
  errors: string[];
  execution_metadata: Record<string, unknown>;
}

export interface ReasoningListItem {
  reasoning_id: string;
  scan_id: string;
  target: string;
  execution_status: string;
  executed_at: string;
  model: string | null;
  attack_path_count: number;
  risk_assessment_count: number;
}

export interface ReasoningListResponse {
  total: number;
  reasoning_results: ReasoningListItem[];
}

export interface GraphNode {
  node_id: string;
  node_type: GraphNodeType;
  label: string;
  scan_id: string;
  properties: Record<string, unknown>;
  created_at: string;
  source: string;
  confidence: string | null;
}

export interface GraphEdge {
  relationship_id: string;
  source_node_id: string;
  target_node_id: string;
  relationship_type: GraphRelationshipType;
  relationship_status: RelationshipStatus;
  source: string;
  evidence_references: EvidenceReference[];
  confidence: string;
  explanation: string;
  scan_id: string;
  properties: Record<string, unknown>;
}

export interface GraphStatistics {
  total_nodes: number;
  total_edges: number;
  hosts: number;
  services: number;
  vulnerabilities: number;
  misconfigurations: number;
  attack_paths: number;
  evidence: number;
}

export interface SerializedGraph {
  scan_id: string;
  graph_type: string;
  created_at: string;
  nodes: GraphNode[];
  edges: GraphEdge[];
  statistics: GraphStatistics;
  validation_warnings: string[];
}

export interface AnalyzedAttackPath {
  path_id: string;
  attack_path_node_id: string;
  title: string;
  starting_asset: string;
  affected_hosts: string[];
  resolved_node_ids: string[];
  missing_node_ids: string[];
  resolved_relationship_ids: string[];
  missing_relationships: string[];
  relevant_cves: string[];
  relevant_misconfigurations: string[];
  assumptions: ReasoningAssumption[];
  missing_evidence: string[];
  supporting_evidence: EvidenceReference[];
  path_length: number;
  continuity_valid: boolean;
  has_cycle: boolean;
  reachability_status: string;
  is_hypothesis: boolean;
  confidence: string;
  potential_impact: string;
  validation_requirements: string[];
}

export interface RiskWeightedPathResult {
  path_id: string;
  title: string;
  path_risk_score: number;
  risk_category: string;
  path_length: number;
  supporting_evidence_count: number;
  confidence: string;
  evidence_confidence?: string;
  relationship_confidence?: string;
  phase3_reference_max_score: number | null;
  cvss_max_score: number | null;
  epss_max_score: number | null;
  kev_count: number;
  assumption_count: number;
  prioritization_explanation: string;
}

export interface GraphBuildResponse {
  scan_id: string;
  graph_type: string;
  neo4j_persisted: boolean;
  neo4j_status: string;
  json_export_path: string;
  statistics: GraphStatistics;
  validation_warnings: string[];
  prioritized_paths: RiskWeightedPathResult[];
}

export interface GraphSummaryResponse {
  scan_id: string;
  statistics: GraphStatistics;
  density: number;
  connected_components: number;
  validation_warnings: string[];
}

export interface GraphPathsResponse {
  scan_id: string;
  total_paths: number;
  paths: AnalyzedAttackPath[];
  prioritized_paths: RiskWeightedPathResult[];
}

export interface GraphHealthResponse {
  status: string;
  neo4j_connected: boolean;
  detail: string;
}
