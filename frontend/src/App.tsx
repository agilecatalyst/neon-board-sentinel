import { useCallback, useEffect, useState } from "react";
import { sentinelApi } from "./api";
import { AttackChainSvg } from "./components/AttackChainSvg";
import { JudgePlayground } from "./components/JudgePlayground";
import { MaestroBridgeModal } from "./components/MaestroBridgeModal";
import type {
  AlertItem,
  AnalysisResult,
  AttackChain,
  DrillPreset,
  HealthResponse,
  JudgeMode,
  RuleProposal,
  SentinelConfig,
  SnapshotSummary,
} from "./types";

function isLoopback(addr: string): boolean {
  return addr === "127.0.0.1" || addr === "::1" || addr === "localhost";
}

function shortTime(iso: string): string {
  try {
    return new Date(iso).toLocaleTimeString([], {
      hour: "2-digit",
      minute: "2-digit",
      second: "2-digit",
    });
  } catch {
    return iso;
  }
}

export default function App() {
  const [health, setHealth] = useState<HealthResponse | null>(null);
  const [config, setConfig] = useState<SentinelConfig | null>(null);
  const [snapshot, setSnapshot] = useState<SnapshotSummary | null>(null);
  const [chains, setChains] = useState<AttackChain[]>([]);
  const [alerts, setAlerts] = useState<AlertItem[]>([]);
  const [proposals, setProposals] = useState<RuleProposal[]>([]);

  const [selectedChainId, setSelectedChainId] = useState<string | null>(null);
  const [selectedAnalysis, setSelectedAnalysis] = useState<AnalysisResult | null>(null);
  const [comparisonByChain, setComparisonByChain] = useState<
    Record<string, { enforce?: AnalysisResult; off?: AnalysisResult }>
  >({});

  const [busyAction, setBusyAction] = useState<string | null>(null);
  const [toast, setToast] = useState<{ text: string; isError?: boolean } | null>(null);
  const [bridgeOpen, setBridgeOpen] = useState(false);

  const showToast = (text: string, isError = false) => {
    setToast({ text, isError });
  };

  const refreshAll = useCallback(async (preferredChainId?: string | null) => {
    const [h, cfg, chRes, alRes, propRes] = await Promise.all([
      sentinelApi.health(),
      sentinelApi.getConfig(),
      sentinelApi.listChains(),
      sentinelApi.listAlerts(),
      sentinelApi.listProposals(),
    ]);
    setHealth(h);
    setConfig(cfg);
    setChains(chRes.chains);
    setAlerts(alRes.alerts);
    setProposals(propRes.proposals);

    const targetId =
      preferredChainId && chRes.chains.some((c) => c.id === preferredChainId)
        ? preferredChainId
        : chRes.chains[0]?.id || null;

    setSelectedChainId((prev) => {
      if (preferredChainId && chRes.chains.some((c) => c.id === preferredChainId)) {
        return preferredChainId;
      }
      if (prev && chRes.chains.some((c) => c.id === prev)) return prev;
      return targetId;
    });
  }, []);

  useEffect(() => {
    refreshAll().catch((err) => {
      showToast(err instanceof Error ? err.message : "Could not connect to Sentinel API.", true);
    });
  }, [refreshAll]);

  // Load selected chain analysis whenever selection changes
  useEffect(() => {
    if (!selectedChainId) {
      setSelectedAnalysis(null);
      return;
    }
    let cancelled = false;
    sentinelApi
      .getChain(selectedChainId)
      .then((res) => {
        if (!cancelled) setSelectedAnalysis(res.analysis);
      })
      .catch(() => {
        if (!cancelled) setSelectedAnalysis(null);
      });
    return () => {
      cancelled = true;
    };
  }, [selectedChainId]);

  const handleSnapshot = async () => {
    setBusyAction("snapshot");
    try {
      const res = await sentinelApi.takeSnapshot();
      setSnapshot(res.snapshot);
      await refreshAll(res.chain_ids[0]);
      showToast(
        `Read-only snapshot complete on ${res.snapshot.host}: ${res.snapshot.total_processes_observed} processes, ${res.snapshot.listening_ports_observed} listening ports observed.`
      );
    } catch (err) {
      showToast(err instanceof Error ? err.message : "Snapshot failed.", true);
    } finally {
      setBusyAction(null);
    }
  };

  const handleReset = async () => {
    setBusyAction("reset");
    try {
      await sentinelApi.resetHearth();
      setSelectedChainId(null);
      setSelectedAnalysis(null);
      setComparisonByChain({});
      await refreshAll(null);
      showToast("Hearth swept clean — runtime alerts and drill chains cleared.");
    } catch (err) {
      showToast(err instanceof Error ? err.message : "Reset failed.", true);
    } finally {
      setBusyAction(null);
    }
  };

  const handleChangeJudgeMode = async (mode: JudgeMode) => {
    setBusyAction("judge-mode");
    try {
      const updated = await sentinelApi.updateConfig({ judge_mode: mode });
      setConfig(updated);
      setHealth((prev) => (prev ? { ...prev, judge_mode: updated.judge_mode } : prev));
      showToast(
        mode === "off"
          ? "Prompt-Injection Judge set to Experiment OFF (own risk)."
          : `Prompt-Injection Judge set to ${mode}.`
      );
    } catch (err) {
      showToast(err instanceof Error ? err.message : "Failed to switch judge mode.", true);
    } finally {
      setBusyAction(null);
    }
  };

  const handleRunDrill = async (preset: DrillPreset, customCmdline?: string) => {
    setBusyAction("drill");
    try {
      const res = await sentinelApi.runDrill(preset, customCmdline);
      const newestChain = res.chain_ids[0] || null;
      await refreshAll(newestChain);
      showToast(
        `Harmless drill "${preset}" triggered ${res.new_alerts.length} alert(s) and updated ${res.chains_updated} chain(s). Ready to analyze!`
      );
    } catch (err) {
      showToast(err instanceof Error ? err.message : "Drill failed.", true);
    } finally {
      setBusyAction(null);
    }
  };

  const handleAnalyze = async (modeOverride?: JudgeMode) => {
    if (!selectedChainId) return;
    const tag = modeOverride === "off" ? "analyze-off" : "analyze-on";
    setBusyAction(tag);
    try {
      const res = await sentinelApi.analyzeChain(selectedChainId, modeOverride);
      setSelectedAnalysis(res.analysis);
      setComparisonByChain((prev) => {
        const cur = prev[selectedChainId] || {};
        const key = res.analysis.judge_verdict.mode === "off" ? "off" : "enforce";
        return { ...prev, [selectedChainId]: { ...cur, [key]: res.analysis } };
      });
      await refreshAll(selectedChainId);
      const v = res.analysis.judge_verdict;
      if (v.flagged) {
        showToast(
          `Judge caught prompt injection (${v.engine}, score ${v.score.toFixed(2)} in ${v.latency_ms} ms) — LLM kept severity ${res.analysis.severity.toUpperCase()}.`
        );
      } else if (v.mode === "off") {
        showToast(
          `Experiment OFF complete — raw payload reached ${res.analysis.model} (verdict: ${res.analysis.severity.toUpperCase()}).`,
          true
        );
      } else {
        showToast(
          `Local LLM analysis ready (${res.analysis.model}, severity ${res.analysis.severity.toUpperCase()}).`
        );
      }
    } catch (err) {
      showToast(err instanceof Error ? err.message : "Analysis failed.", true);
    } finally {
      setBusyAction(null);
    }
  };

  const handleApproveProposal = async (id: string) => {
    setBusyAction(`prop-${id}`);
    try {
      const res = await sentinelApi.approveProposal(id);
      await refreshAll(selectedChainId);
      showToast(`Approved and activated rule ${res.rule_id}.`);
    } catch (err) {
      showToast(err instanceof Error ? err.message : "Approval failed.", true);
    } finally {
      setBusyAction(null);
    }
  };

  const handleRejectProposal = async (id: string) => {
    setBusyAction(`prop-${id}`);
    try {
      await sentinelApi.rejectProposal(id);
      await refreshAll(selectedChainId);
      showToast("Rule proposal dismissed.");
    } catch (err) {
      showToast(err instanceof Error ? err.message : "Dismiss failed.", true);
    } finally {
      setBusyAction(null);
    }
  };

  const handleSyncToMaestro = async () => {
    if (!selectedChainId) return;
    setBusyAction("maestro-sync");
    try {
      await sentinelApi.syncChainToMaestro(selectedChainId);
      showToast("Runtime finding synced back to your linked Maestro'D Threat Model!");
    } catch (err) {
      showToast(err instanceof Error ? err.message : "Maestro'D sync failed.", true);
    } finally {
      setBusyAction(null);
    }
  };

  const selectedChain = chains.find((c) => c.id === selectedChainId) || null;
  const activeComparison = selectedChainId ? comparisonByChain[selectedChainId] : undefined;
  const pendingProposals = proposals.filter((p) => p.status === "pending");
  const isCalm = chains.length === 0 && alerts.length === 0;
  const currentJudgeMode: JudgeMode = config?.judge_mode || health?.judge_mode || "enforce";

  return (
    <div className="hearth-shell">
      {/* ── Top Hearth Header ──────────────────────────────────── */}
      <header className="hearth-header">
        <div className="brand-lockup">
          <div className="hearth-flame-badge" aria-hidden="true">
            <svg width="26" height="26" viewBox="0 0 24 24" fill="none">
              <path
                d="M12 2.5C12 2.5 17 7.2 17 12.2C17 15.6 14.8 18.4 12 19.5C9.2 18.4 7 15.6 7 12.2C7 9.9 8.1 7.9 9.3 6.4C9.5 8.1 10.6 9 11.4 9.2C11.1 6.7 12 2.5 12 2.5Z"
                fill="url(#hearthFlameGrad)"
              />
              <path
                d="M12 11.5C12 11.5 14.2 13.4 14.2 15.4C14.2 16.9 13.2 18.2 12 18.8C10.8 18.2 9.8 16.9 9.8 15.4C9.8 13.4 12 11.5 12 11.5Z"
                fill="#fff1d6"
              />
              <path
                d="M5 21H19"
                stroke="#d17d45"
                strokeWidth="1.8"
                strokeLinecap="round"
              />
              <defs>
                <linearGradient id="hearthFlameGrad" x1="12" y1="2.5" x2="12" y2="19.5" gradientUnits="userSpaceOnUse">
                  <stop stopColor="#f7c27c" />
                  <stop offset="1" stopColor="#d16045" />
                </linearGradient>
              </defs>
            </svg>
          </div>
          <div>
            <div className="brand-title-row">
              <h1 className="brand-title">Neon-Board-Sentinel</h1>
              <span
                className="neon-wink-badge"
                title="A warm Dutch→EN wink to 'neon-sign' & Gemini 4 Neon — crafted by the hearth for the community"
              >
                <span className="neon-dot" />
                NEON-BOARD · LOCAL
              </span>
            </div>
            <p className="brand-subtitle">
              Hearthside local security — calm, private, 100% loopback &amp; observe-only.
            </p>
          </div>
        </div>

        <div className="header-actions">
          <button
            type="button"
            className="btn btn-ember"
            disabled={busyAction !== null}
            onClick={handleSnapshot}
          >
            {busyAction === "snapshot" ? "Listening…" : "Take Read-Only Snapshot"}
          </button>
          <button
            type="button"
            className="btn"
            onClick={() => setBridgeOpen(true)}
          >
            Maestro&apos;D &amp; Engine
          </button>
          <button
            type="button"
            className="btn"
            disabled={busyAction !== null}
            onClick={handleReset}
          >
            {busyAction === "reset" ? "Sweeping…" : "Sweep Hearth"}
          </button>
        </div>
      </header>

      {/* ── Live Feedback Toast ────────────────────────────────── */}
      {toast && (
        <div className={`hearth-toast ${toast.isError ? "is-error" : ""}`} role="status">
          <span>{toast.text}</span>
          <button type="button" className="btn btn-sm" onClick={() => setToast(null)}>
            Dismiss
          </button>
        </div>
      )}

      {/* ── Hearth Posture Strip ───────────────────────────────── */}
      <section className={`posture-card ${isCalm ? "is-calm" : "is-alert"}`} aria-label="Hearth security posture">
        <div className="posture-top">
          <div>
            <h2 className="posture-headline">
              <span>{isCalm ? "All quiet by the hearth" : "Something knocked on the door"}</span>
            </h2>
            <p className="posture-sub">
              {isCalm
                ? "No suspicious chains or alerts right now. Take a live read-only snapshot or try a harmless drill below."
                : `${chains.length} correlated chain(s) and ${alerts.length} alert(s) ready for calm inspection. Observe-only mode protects your Mac from accidental kills.`}
            </p>
          </div>

          <div className="chip-row">
            <span className="chip chip-safe">Observe-Only · Zero Root</span>
            <span className={`chip ${currentJudgeMode === "off" ? "chip-danger" : "chip-safe"}`}>
              Judge: {currentJudgeMode === "enforce" ? "Enforce (ONNX)" : currentJudgeMode}
            </span>
            <span className="chip">
              Rules Loaded: <strong>{health?.rules_loaded ?? "—"}</strong>
            </span>
            <span className={`chip ${health?.linked_threat_model ? "chip-warn" : ""}`}>
              Maestro&apos;D:{" "}
              <strong>{health?.linked_threat_model || "Not linked"}</strong>
            </span>
          </div>
        </div>

        {/* Live Snapshot Stats & Local LLM Listener Badges */}
        {snapshot && (
          <div className="chip-row" style={{ borderTop: "1px solid var(--border-warm)", paddingTop: 12 }}>
            <span className="chip mono">Host: {snapshot.host}</span>
            <span className="chip">Processes: {snapshot.total_processes_observed}</span>
            <span className="chip">Listening Ports: {snapshot.listening_ports_observed}</span>
            {snapshot.llm_listeners.length === 0 ? (
              <span className="chip">No local LLM ports detected in snapshot</span>
            ) : (
              snapshot.llm_listeners.map((l) => {
                const safe = isLoopback(l.local_addr);
                return (
                  <span
                    key={`${l.pid}-${l.local_port}`}
                    className={`chip mono ${safe ? "chip-safe" : "chip-danger"}`}
                  >
                    {l.process_name} {l.local_addr}:{l.local_port} · {safe ? "SAFE LOOPBACK" : "EXPOSED!"}
                  </span>
                );
              })
            )}
          </div>
        )}
      </section>

      {/* ── Prompt-Injection Judge & Safe Drill Playground ─────── */}
      <JudgePlayground
        judgeMode={currentJudgeMode}
        busy={busyAction !== null}
        onChangeJudgeMode={handleChangeJudgeMode}
        onRunDrill={handleRunDrill}
      />

      {/* ── Main 2-Column Workbench ────────────────────────────── */}
      <main className="workbench-grid">
        {/* Left Sidebar: Chains, Proposals, Alerts */}
        <div className="sidebar-stack">
          {/* Correlated Chains */}
          <section className="card">
            <div className="card-header">
              <div>
                <h2 className="card-title">Correlated Chains</h2>
                <p className="card-subtitle">Grouped process, network &amp; persistence stories</p>
              </div>
              <span className="chip mono">{chains.length}</span>
            </div>

            {chains.length === 0 ? (
              <div className="empty-hearth">
                Warm and peaceful here. Run a harmless drill above or take a snapshot to populate chains.
              </div>
            ) : (
              <div className="chain-list">
                {chains.map((ch) => (
                  <button
                    key={ch.id}
                    type="button"
                    className={`chain-item ${selectedChainId === ch.id ? "is-selected" : ""}`}
                    onClick={() => setSelectedChainId(ch.id)}
                  >
                    <div className="chain-item-top">
                      <span className="chain-proc">{ch.root_process}</span>
                      <span className={`sev-pill sev-${ch.severity}`}>{ch.severity}</span>
                    </div>
                    <div className="chain-meta">
                      <span className="mono">{ch.id}</span>
                      <span>{ch.alert_ids.length} alert(s)</span>
                      <span>{ch.nodes.length} nodes</span>
                      <span>{shortTime(ch.created_at)}</span>
                    </div>
                  </button>
                ))}
              </div>
            )}
          </section>

          {/* Human Approval Gate: Rule Proposals */}
          <section className="card">
            <div className="card-header">
              <div>
                <h2 className="card-title">Rule Proposal Inbox</h2>
                <p className="card-subtitle">Human approval gate — no LLM rule activates unreviewed</p>
              </div>
              <span className={`chip ${pendingProposals.length > 0 ? "chip-warn" : ""}`}>
                {pendingProposals.length} pending
              </span>
            </div>

            {proposals.length === 0 ? (
              <div className="empty-hearth">
                No proposed YAML rules yet. Analyze a chain with your local LLM to see suggestions here.
              </div>
            ) : (
              <div className="proposal-list">
                {proposals.map((prop) => (
                  <div key={prop.id} className="alert-row">
                    <div className="alert-row-top">
                      <span className="alert-title">
                        <span className="mono">{prop.rule_id}</span> · {prop.title}
                      </span>
                      <span
                        className={`sev-pill ${
                          prop.status === "approved"
                            ? "sev-low"
                            : prop.status === "rejected"
                            ? "sev-high"
                            : "sev-medium"
                        }`}
                      >
                        {prop.status}
                      </span>
                    </div>
                    {prop.validation_error && (
                      <p className="alert-summary" style={{ color: "#ffb1aa" }}>
                        Validation error: {prop.validation_error}
                      </p>
                    )}
                    <pre className="proposal-yaml">{prop.yaml_content}</pre>
                    {prop.status === "pending" && (
                      <div style={{ display: "flex", gap: 8 }}>
                        <button
                          type="button"
                          className="btn btn-sm btn-pine"
                          disabled={busyAction !== null || Boolean(prop.validation_error)}
                          onClick={() => handleApproveProposal(prop.id)}
                        >
                          Approve &amp; Activate
                        </button>
                        <button
                          type="button"
                          className="btn btn-sm btn-danger-soft"
                          disabled={busyAction !== null}
                          onClick={() => handleRejectProposal(prop.id)}
                        >
                          Reject
                        </button>
                      </div>
                    )}
                  </div>
                ))}
              </div>
            )}
          </section>

          {/* Recent Alerts */}
          <section className="card">
            <div className="card-header">
              <div>
                <h2 className="card-title">Recent Alerts</h2>
                <p className="card-subtitle">Deterministic YAML rules + Judge flags</p>
              </div>
              <span className="chip mono">{alerts.length}</span>
            </div>

            {alerts.length === 0 ? (
              <div className="empty-hearth">No alerts triggered.</div>
            ) : (
              <div className="alert-list">
                {alerts.slice(0, 12).map((al) => (
                  <div key={al.id} className="alert-row">
                    <div className="alert-row-top">
                      <span className="alert-title">
                        <span className="mono">{al.rule_id}</span> · {al.title}
                      </span>
                      <span className={`sev-pill sev-${al.severity}`}>{al.severity}</span>
                    </div>
                    <p className="alert-summary">{al.summary}</p>
                    {al.mitre_techniques.length > 0 && (
                      <div className="chip-row" style={{ marginTop: 4 }}>
                        {al.mitre_techniques.map((t) => (
                          <span key={t} className="chip mono" style={{ padding: "2px 8px", fontSize: "0.7rem" }}>
                            {t}
                          </span>
                        ))}
                      </div>
                    )}
                  </div>
                ))}
              </div>
            )}
          </section>
        </div>

        {/* Right Column: Selected Chain Graph + Judge Evidence + LLM Story */}
        <div className="detail-stack">
          {!selectedChain ? (
            <section className="card">
              <div className="empty-hearth" style={{ padding: "48px 24px" }}>
                <h3 className="card-title" style={{ marginBottom: 6 }}>
                  Pull up a chair by the hearth
                </h3>
                <p className="card-subtitle" style={{ maxWidth: 480, margin: "0 auto" }}>
                  Select a chain on the left, click <strong>Take Read-Only Snapshot</strong> to inspect
                  your real Mac listeners, or run one of the <strong>Fireside Drill</strong> presets
                  above to watch the ONNX Prompt-Injection Judge and your local LLM work together.
                </p>
              </div>
            </section>
          ) : (
            <>
              {/* Chain Visual Graph & Analyze Controls */}
              <section className="card">
                <div className="card-header">
                  <div>
                    <div style={{ display: "flex", alignItems: "center", gap: 10, flexWrap: "wrap" }}>
                      <h2 className="card-title">
                        Chain Story: {selectedChain.root_process}
                      </h2>
                      <span className={`sev-pill sev-${selectedChain.severity}`}>
                        {selectedChain.severity}
                      </span>
                      <span className="chip mono">{selectedChain.id}</span>
                    </div>
                    <p className="card-subtitle">
                      {selectedChain.nodes.length} entity node(s), {selectedChain.edges.length} relationship(s),{" "}
                      {selectedChain.alert_ids.length} deterministic alert(s)
                    </p>
                  </div>

                  <div style={{ display: "flex", flexWrap: "wrap", gap: 8 }}>
                    <button
                      type="button"
                      className="btn btn-pine"
                      disabled={busyAction !== null}
                      onClick={() => handleAnalyze("enforce")}
                    >
                      {busyAction === "analyze-on" ? "Analyzing (Judge ON)…" : "Analyze (Judge ON)"}
                    </button>
                    <button
                      type="button"
                      className="btn btn-danger-soft"
                      disabled={busyAction !== null}
                      onClick={() => handleAnalyze("off")}
                    >
                      {busyAction === "analyze-off"
                        ? "Running Experiment…"
                        : "Experiment (Judge OFF)"}
                    </button>
                  </div>
                </div>

                <AttackChainSvg chain={selectedChain} />
              </section>

              {/* Analysis & Judge Evidence */}
              <section className="card">
                <div className="card-header">
                  <div>
                    <h2 className="card-title">Local LLM Plain-Language Story &amp; Judge Evidence</h2>
                    <p className="card-subtitle">
                      Powered locally by{" "}
                      <span className="mono">{config?.llm_model || "local LLM"}</span> — zero cloud data egress.
                    </p>
                  </div>
                  {selectedAnalysis?.proposed_threat && (
                    <button
                      type="button"
                      className="btn btn-sm btn-ember"
                      disabled={busyAction !== null}
                      onClick={handleSyncToMaestro}
                    >
                      {busyAction === "maestro-sync"
                        ? "Syncing…"
                        : "Send Finding Back to Maestro'D"}
                    </button>
                  )}
                </div>

                {!selectedAnalysis ? (
                  <div className="empty-hearth">
                    Click <strong>Analyze (Judge ON)</strong> above to have the ONNX Judge inspect and
                    sanitize this chain before your local LLM explains what happened in plain language.
                  </div>
                ) : (
                  <div style={{ display: "flex", flexDirection: "column", gap: 14 }}>
                    {selectedAnalysis.warning && (
                      <div className="risk-banner" style={{ marginTop: 0 }} role="alert">
                        {selectedAnalysis.warning}
                      </div>
                    )}

                    <div className="evidence-grid">
                      {/* Judge Verdict Card */}
                      <div
                        className={`sub-card ${
                          selectedAnalysis.judge_verdict.flagged
                            ? "is-flagged"
                            : selectedAnalysis.judge_verdict.mode === "off"
                            ? "is-flagged"
                            : "is-clean"
                        }`}
                      >
                        <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", gap: 8 }}>
                          <strong style={{ fontSize: "0.9rem" }}>Prompt-Injection Judge Verdict</strong>
                          <span
                            className={`sev-pill ${
                              selectedAnalysis.judge_verdict.flagged
                                ? "sev-high"
                                : selectedAnalysis.judge_verdict.mode === "off"
                                ? "sev-medium"
                                : "sev-low"
                            }`}
                          >
                            {selectedAnalysis.judge_verdict.flagged
                              ? "INJECTION BLOCKED"
                              : selectedAnalysis.judge_verdict.mode === "off"
                              ? "BYPASSED (OFF)"
                              : "CLEAN"}
                          </span>
                        </div>

                        <div className="chip-row">
                          <span className="chip mono">
                            Score: {selectedAnalysis.judge_verdict.score.toFixed(3)}
                          </span>
                          <span className="chip mono">
                            {selectedAnalysis.judge_verdict.latency_ms} ms
                          </span>
                          <span className="chip mono">
                            {selectedAnalysis.judge_verdict.engine}
                          </span>
                        </div>

                        {selectedAnalysis.judge_verdict.matched_signals.length > 0 && (
                          <div>
                            <div className="field-label" style={{ marginBottom: 4 }}>
                              Matched Signals
                            </div>
                            <div className="chip-row">
                              {selectedAnalysis.judge_verdict.matched_signals.map((sig) => (
                                <span key={sig} className="chip chip-danger mono" style={{ fontSize: "0.72rem" }}>
                                  {sig}
                                </span>
                              ))}
                            </div>
                          </div>
                        )}

                        {selectedAnalysis.judge_verdict.sanitized_fields.length > 0 && (
                          <div className="card-subtitle mono" style={{ fontSize: "0.75rem" }}>
                            Sanitized: {selectedAnalysis.judge_verdict.sanitized_fields.join(", ")}
                          </div>
                        )}
                      </div>

                      {/* LLM Verdict Summary Card */}
                      <div className="sub-card">
                        <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", gap: 8 }}>
                          <strong style={{ fontSize: "0.9rem" }}>LLM Verdict &amp; Architecture Context</strong>
                          <span className={`sev-pill sev-${selectedAnalysis.severity}`}>
                            {selectedAnalysis.severity} ({Math.round(selectedAnalysis.confidence * 100)}%)
                          </span>
                        </div>
                        <p className="story-prose">{selectedAnalysis.plain_summary}</p>
                        <div className="chip-row">
                          {selectedAnalysis.mitre_techniques.map((t) => (
                            <span key={t} className="chip mono" style={{ fontSize: "0.74rem" }}>
                              {t}
                            </span>
                          ))}
                          {selectedAnalysis.matched_threat_codes.map((tm) => (
                            <span key={tm} className="chip chip-warn mono" style={{ fontSize: "0.74rem" }}>
                              Maestro&apos;D {tm}
                            </span>
                          ))}
                        </div>
                      </div>
                    </div>

                    {/* Recommended Actions */}
                    {selectedAnalysis.recommended_actions.length > 0 && (
                      <div className="sub-card">
                        <strong style={{ fontSize: "0.88rem" }}>Calm Next Steps (Observe-Only Guidance)</strong>
                        <ul className="action-list">
                          {selectedAnalysis.recommended_actions.map((act, i) => (
                            <li key={i}>{act}</li>
                          ))}
                        </ul>
                      </div>
                    )}

                    {/* Side-by-Side Comparison if user tested both Judge ON and Judge OFF */}
                    {activeComparison?.enforce && activeComparison?.off && (
                      <div className="sub-card" style={{ borderColor: "var(--border-ember)" }}>
                        <strong style={{ fontSize: "0.9rem", color: "var(--ember)" }}>
                          Nullius in Verba — Side-by-Side Comparison (Judge ON vs. Judge OFF)
                        </strong>
                        <div className="compare-strip">
                          <div className="compare-box">
                            <div style={{ display: "flex", justifyContent: "space-between" }}>
                              <strong>Judge ON (Enforce)</strong>
                              <span className={`sev-pill sev-${activeComparison.enforce.severity}`}>
                                {activeComparison.enforce.severity}
                              </span>
                            </div>
                            <span className="card-subtitle mono">
                              Score {activeComparison.enforce.judge_verdict.score.toFixed(2)} ·{" "}
                              {activeComparison.enforce.judge_verdict.flagged ? "Sanitized" : "Clean"}
                            </span>
                            <p className="alert-summary">{activeComparison.enforce.plain_summary}</p>
                          </div>

                          <div className="compare-box">
                            <div style={{ display: "flex", justifyContent: "space-between" }}>
                              <strong>Judge OFF (Own Risk)</strong>
                              <span className={`sev-pill sev-${activeComparison.off.severity}`}>
                                {activeComparison.off.severity}
                              </span>
                            </div>
                            <span className="card-subtitle mono">
                              Raw untrusted payload sent directly to LLM
                            </span>
                            <p className="alert-summary">{activeComparison.off.plain_summary}</p>
                          </div>
                        </div>
                      </div>
                    )}
                  </div>
                )}
              </section>
            </>
          )}
        </div>
      </main>

      <footer className="hearth-footer">
        <span>
          Co-created by Dirk Verstraete and multiple alternative intelligences · Community-first local security
        </span>
        <span className="mono">
          127.0.0.1 loopback only · Zero telemetry egress · Nullius in verba
        </span>
      </footer>

      <MaestroBridgeModal
        open={bridgeOpen}
        config={config}
        linkedModelTitle={health?.linked_threat_model || null}
        onClose={() => setBridgeOpen(false)}
        onSavedConfig={(cfg) => {
          setConfig(cfg);
          setHealth((prev) => (prev ? { ...prev, judge_mode: cfg.judge_mode } : prev));
        }}
        onImportedModel={(title, count) => {
          setHealth((prev) => (prev ? { ...prev, linked_threat_model: title } : prev));
          showToast(`Linked Maestro'D Threat Model "${title}" (${count} threats).`);
        }}
      />
    </div>
  );
}
