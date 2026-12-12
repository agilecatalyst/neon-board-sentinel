export type Severity = "low" | "medium" | "high" | "critical";
export type JudgeMode = "enforce" | "heuristic_only" | "off";
export type ProposalStatus = "pending" | "approved" | "rejected";
export type DrillPreset =
  | "classic_injection"
  | "base64_semantic"
  | "unicode_tags"
  | "cyrillic_homoglyph"
  | "exposed_llm_port";

export interface HealthResponse {
  status: string;
  service: string;
  judge_mode: JudgeMode;
  response_mode: "observe_only";
  rules_loaded: number;
  linked_threat_model: string | null;
}

export interface SentinelConfig {
  llm_base_url: string;
  llm_model: string;
  llm_reasoning_effort: string;
  judge_mode: JudgeMode;
  judge_threshold: number;
  maestro_api_url: string;
  response_mode: "observe_only";
  has_llm_api_key?: boolean;
}

export interface LlmListener {
  process_name: string;
  pid: number;
  user: string;
  local_addr: string;
  local_port: number;
}

export interface SnapshotSummary {
  host: string;
  total_processes_observed: number;
  listening_ports_observed: number;
  llm_listeners: LlmListener[];
  events_emitted: number;
}

export interface AlertItem {
  id: string;
  timestamp: string;
  rule_id: string;
  title: string;
  severity: Severity;
  event_id: string;
  chain_id?: string | null;
  mitre_techniques: string[];
  threat_codes: string[];
  summary: string;
  evidence: Record<string, unknown>;
}

export interface ChainNode {
  id: string;
  kind?: "process" | "socket" | "listen" | "persistence" | "file" | string;
  label?: string;
  pid?: number;
  process_name?: string;
  cmdline?: string;
}

export interface ChainEdge {
  source: string;
  target: string;
  relation?: string;
  timestamp?: string;
  event_id?: string;
}

export interface AttackChain {
  id: string;
  created_at: string;
  root_pid?: number | null;
  root_process: string;
  severity: Severity;
  event_ids: string[];
  alert_ids: string[];
  nodes: ChainNode[];
  edges: ChainEdge[];
  mermaid: string;
}

export interface JudgeVerdict {
  mode: JudgeMode;
  flagged: boolean;
  score: number;
  engine: string;
  latency_ms: number;
  matched_signals: string[];
  sanitized_fields: string[];
  warning?: string | null;
}

export interface ProposedThreat {
  name: string;
  stride_category: string;
  description: string;
  target: string;
  source: string;
  likelihood: "Low" | "Medium" | "High";
  impact: string;
  mitigations: string[];
  prerequisites: string[];
  vector: string;
}

export interface AnalysisResult {
  chain_id: string;
  analyzed_at: string;
  model: string;
  judge_verdict: JudgeVerdict;
  plain_summary: string;
  severity: Severity;
  confidence: number;
  mitre_techniques: string[];
  matched_threat_codes: string[];
  recommended_actions: string[];
  proposed_rule_yaml?: string | null;
  proposed_threat?: ProposedThreat | null;
  warning?: string | null;
}

export interface RuleProposal {
  id: string;
  created_at: string;
  chain_id: string;
  rule_id: string;
  title: string;
  yaml_content: string;
  status: ProposalStatus;
  validation_error?: string | null;
}

export interface MaestroModelSummary {
  id: string;
  title?: string;
  name?: string;
  state?: string;
  threat_count?: number;
  created_at?: string;
}

export interface DrillResponse {
  preset: DrillPreset;
  harmless_sandbox: boolean;
  ingested: number;
  new_alerts: AlertItem[];
  chains_updated: number;
  chain_ids: string[];
}

export interface SnapshotResponse {
  snapshot: SnapshotSummary;
  ingested: number;
  new_alerts: AlertItem[];
  chains_updated: number;
  chain_ids: string[];
}

export interface AnalyzeResponse {
  analysis: AnalysisResult;
  injection_alert: AlertItem | null;
  rule_proposal: RuleProposal | null;
}
