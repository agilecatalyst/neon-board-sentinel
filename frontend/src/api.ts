import type {
  AlertItem,
  AnalysisResult,
  AnalyzeResponse,
  AttackChain,
  DrillPreset,
  DrillResponse,
  HealthResponse,
  JudgeMode,
  MaestroModelSummary,
  RuleProposal,
  SentinelConfig,
  SnapshotResponse,
} from "./types";

const API_BASE = "/api";

async function apiFetch<T>(path: string, init?: RequestInit): Promise<T> {
  const res = await fetch(`${API_BASE}${path}`, {
    ...init,
    headers: {
      "Content-Type": "application/json",
      ...(init?.headers || {}),
    },
  });
  if (!res.ok) {
    let detail = `${res.status} ${res.statusText}`;
    try {
      const body = await res.json();
      if (body?.detail) detail = String(body.detail);
    } catch {
      // keep status text
    }
    throw new Error(detail);
  }
  return (await res.json()) as T;
}

export const sentinelApi = {
  health: () => apiFetch<HealthResponse>("/health"),
  getConfig: () => apiFetch<SentinelConfig>("/config"),
  updateConfig: (patch: Partial<SentinelConfig>) =>
    apiFetch<SentinelConfig>("/config", {
      method: "PUT",
      body: JSON.stringify(patch),
    }),
  listChains: () => apiFetch<{ count: number; chains: AttackChain[] }>("/chains"),
  getChain: (chainId: string) =>
    apiFetch<{ chain: AttackChain; analysis: AnalysisResult | null }>(
      `/chains/${encodeURIComponent(chainId)}`
    ),
  listAlerts: () => apiFetch<{ count: number; alerts: AlertItem[] }>("/alerts"),
  listProposals: () =>
    apiFetch<{ count: number; proposals: RuleProposal[] }>("/proposals"),
  approveProposal: (id: string) =>
    apiFetch<{ approved: boolean; rule_id: string; proposal: RuleProposal }>(
      `/proposals/${encodeURIComponent(id)}/approve`,
      { method: "POST" }
    ),
  rejectProposal: (id: string) =>
    apiFetch<{ rejected: boolean; proposal: RuleProposal }>(
      `/proposals/${encodeURIComponent(id)}/reject`,
      { method: "POST" }
    ),
  takeSnapshot: () =>
    apiFetch<SnapshotResponse>("/scan/snapshot", {
      method: "POST",
      body: JSON.stringify({ watched_dirs: [] }),
    }),
  runDrill: (preset: DrillPreset, customCmdline?: string) =>
    apiFetch<DrillResponse>("/drill/run", {
      method: "POST",
      body: JSON.stringify({
        preset,
        custom_cmdline: customCmdline?.trim() || null,
      }),
    }),
  resetHearth: () => apiFetch<{ cleared: boolean }>("/reset", { method: "POST" }),
  analyzeChain: (chainId: string, judgeModeOverride?: JudgeMode) =>
    apiFetch<AnalyzeResponse>(`/analyze/${encodeURIComponent(chainId)}`, {
      method: "POST",
      body: JSON.stringify(
        judgeModeOverride ? { judge_mode_override: judgeModeOverride } : {}
      ),
    }),
  listMaestroModels: () =>
    apiFetch<{ count: number; items: MaestroModelSummary[] }>("/maestro/models"),
  importMaestroModel: (modelId: string) =>
    apiFetch<{ imported: boolean; id: string; title: string; threat_count: number }>(
      `/maestro/import/${encodeURIComponent(modelId)}`,
      { method: "POST" }
    ),
  syncChainToMaestro: (chainId: string) =>
    apiFetch<{ synced: boolean; maestro_model_id: string; result: unknown }>(
      `/maestro/sync/${encodeURIComponent(chainId)}`,
      { method: "POST" }
    ),
};
