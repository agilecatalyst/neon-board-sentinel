import { useEffect, useRef, useState } from "react";
import { sentinelApi } from "../api";
import type { MaestroModelSummary, SentinelConfig } from "../types";

interface MaestroBridgeModalProps {
  open: boolean;
  config: SentinelConfig | null;
  linkedModelTitle: string | null;
  onClose: () => void;
  onSavedConfig: (cfg: SentinelConfig) => void;
  onImportedModel: (title: string, threatCount: number) => void;
}

export function MaestroBridgeModal({
  open,
  config,
  linkedModelTitle,
  onClose,
  onSavedConfig,
  onImportedModel,
}: MaestroBridgeModalProps) {
  const dialogRef = useRef<HTMLDialogElement>(null);

  const [llmBaseUrl, setLlmBaseUrl] = useState("");
  const [llmModel, setLlmModel] = useState("");
  const [reasoningEffort, setReasoningEffort] = useState("low");
  const [judgeThreshold, setJudgeThreshold] = useState(0.75);
  const [maestroUrl, setMaestroUrl] = useState("");

  const [models, setModels] = useState<MaestroModelSummary[]>([]);
  const [loadingModels, setLoadingModels] = useState(false);
  const [saving, setSaving] = useState(false);
  const [importingId, setImportingId] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);

  // Sync dialog element with React `open` state using native showModal()
  useEffect(() => {
    const dlg = dialogRef.current;
    if (!dlg) return;
    if (open && !dlg.open) {
      dlg.showModal();
    } else if (!open && dlg.open) {
      dlg.close();
    }
  }, [open]);

  // Populate fields when opening
  useEffect(() => {
    if (!open || !config) return;
    setLlmBaseUrl(config.llm_base_url);
    setLlmModel(config.llm_model);
    setReasoningEffort(config.llm_reasoning_effort || "low");
    setJudgeThreshold(config.judge_threshold ?? 0.75);
    setMaestroUrl(config.maestro_api_url);
    setError(null);
    setNotice(null);
    void discoverModels();
  }, [open, config]);

  const discoverModels = async () => {
    setLoadingModels(true);
    setError(null);
    try {
      const res = await sentinelApi.listMaestroModels();
      setModels(res.items || []);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Could not reach Maestro'D.");
    } finally {
      setLoadingModels(false);
    }
  };

  const handleSave = async (e: React.FormEvent) => {
    e.preventDefault();
    setSaving(true);
    setError(null);
    setNotice(null);
    try {
      const updated = await sentinelApi.updateConfig({
        llm_base_url: llmBaseUrl.trim(),
        llm_model: llmModel.trim(),
        llm_reasoning_effort: reasoningEffort,
        judge_threshold: judgeThreshold,
        maestro_api_url: maestroUrl.trim(),
      });
      onSavedConfig(updated);
      setNotice("Engine & Maestro'D endpoints saved (OWASP A10 validated).");
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to save settings.");
    } finally {
      setSaving(false);
    }
  };

  const handleImport = async (modelId: string) => {
    setImportingId(modelId);
    setError(null);
    setNotice(null);
    try {
      const res = await sentinelApi.importMaestroModel(modelId);
      onImportedModel(res.title, res.threat_count);
      setNotice(`Linked "${res.title}" (${res.threat_count} threats imported into Sentinel).`);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to import Threat Model.");
    } finally {
      setImportingId(null);
    }
  };

  // Safari fallback for light-dismiss when clicking backdrop outside dialog box
  const handleBackdropClick = (e: React.MouseEvent<HTMLDialogElement>) => {
    const dlg = dialogRef.current;
    if (!dlg || e.target !== dlg) return;
    const rect = dlg.getBoundingClientRect();
    const inside =
      e.clientX >= rect.left &&
      e.clientX <= rect.right &&
      e.clientY >= rect.top &&
      e.clientY <= rect.bottom;
    if (!inside) {
      onClose();
    }
  };

  return (
    <dialog
      ref={dialogRef}
      className="hearth-dialog"
      aria-labelledby="maestro-bridge-dialog-title"
      onClose={onClose}
      onClick={handleBackdropClick}
      {...({ closedby: "any" } as Record<string, string>)}
    >
      <div className="dialog-inner">
        <div className="dialog-header">
          <div>
            <h2 id="maestro-bridge-dialog-title" className="dialog-title">
              Maestro&apos;D Bridge &amp; Local Engine
            </h2>
            <p className="card-subtitle">
              Link a live Maestro&apos;D Threat Model and tune your loopback LLM endpoint.
            </p>
          </div>
          <button type="button" className="btn btn-sm" onClick={onClose}>
            Close
          </button>
        </div>

        {error && (
          <div className="hearth-toast is-error" role="alert">
            <span>{error}</span>
          </div>
        )}
        {notice && (
          <div className="hearth-toast" role="status">
            <span>{notice}</span>
          </div>
        )}

        {/* Section 1: Maestro'D Live Threat Models */}
        <section style={{ display: "flex", flexDirection: "column", gap: 10 }}>
          <div style={{ display: "flex", alignItems: "center", justifyContent: "space-between", gap: 8 }}>
            <div>
              <strong style={{ fontSize: "0.92rem" }}>Live Maestro&apos;D Threat Models</strong>
              <div className="card-subtitle">
                Currently linked:{" "}
                <strong style={{ color: "var(--ember)" }}>
                  {linkedModelTitle || "None yet"}
                </strong>
              </div>
            </div>
            <button
              type="button"
              className="btn btn-sm"
              disabled={loadingModels}
              onClick={discoverModels}
            >
              {loadingModels ? "Checking…" : "Refresh Models"}
            </button>
          </div>

          {models.length === 0 ? (
            <div className="empty-hearth" style={{ padding: "14px 16px" }}>
              {loadingModels
                ? "Looking for Maestro'D on loopback…"
                : "No Maestro'D Threat Models found yet. Make sure Maestro'D is running on its configured port."}
            </div>
          ) : (
            <div style={{ display: "flex", flexDirection: "column", gap: 8 }}>
              {models.map((m) => {
                const label = m.title || m.name || m.id;
                const isLinked = linkedModelTitle === label;
                return (
                  <div key={m.id} className="maestro-model-row">
                    <div>
                      <div style={{ fontWeight: 600, fontSize: "0.88rem" }}>{label}</div>
                      <div className="card-subtitle mono" style={{ fontSize: "0.74rem" }}>
                        {m.state || "READY"}
                        {typeof m.threat_count === "number" ? ` · ${m.threat_count} threats` : ""}
                      </div>
                    </div>
                    <button
                      type="button"
                      className={`btn btn-sm ${isLinked ? "btn-pine" : "btn-ember"}`}
                      disabled={importingId === m.id}
                      onClick={() => handleImport(m.id)}
                    >
                      {importingId === m.id ? "Linking…" : isLinked ? "Re-sync" : "Link Model"}
                    </button>
                  </div>
                );
              })}
            </div>
          )}
        </section>

        {/* Section 2: Local LLM & Endpoint Config */}
        <form
          onSubmit={handleSave}
          style={{
            display: "flex",
            flexDirection: "column",
            gap: 12,
            borderTop: "1px solid var(--border-warm)",
            paddingTop: 16,
          }}
        >
          <strong style={{ fontSize: "0.92rem" }}>Local Engine Settings (Loopback-First)</strong>
          <div className="form-grid">
            <label className="field-group">
              <span className="field-label">Local LLM Base URL</span>
              <input
                type="url"
                className="hearth-input mono"
                value={llmBaseUrl}
                onChange={(e) => setLlmBaseUrl(e.target.value)}
                required
              />
            </label>
            <label className="field-group">
              <span className="field-label">Local LLM Model ID</span>
              <input
                type="text"
                className="hearth-input mono"
                value={llmModel}
                onChange={(e) => setLlmModel(e.target.value)}
                required
              />
            </label>
            <label className="field-group">
              <span className="field-label">Maestro&apos;D API URL</span>
              <input
                type="url"
                className="hearth-input mono"
                value={maestroUrl}
                onChange={(e) => setMaestroUrl(e.target.value)}
                required
              />
            </label>
            <label className="field-group">
              <span className="field-label">Reasoning Effort</span>
              <select
                className="hearth-input"
                value={reasoningEffort}
                onChange={(e) => setReasoningEffort(e.target.value)}
              >
                <option value="low">low (fast, recommended)</option>
                <option value="medium">medium</option>
                <option value="high">high</option>
              </select>
            </label>
          </div>

          <label className="field-group">
            <span className="field-label">
              ONNX Injection Judge Threshold: <strong className="mono">{judgeThreshold.toFixed(2)}</strong>
            </span>
            <input
              type="range"
              min={0.1}
              max={0.99}
              step={0.05}
              value={judgeThreshold}
              onChange={(e) => setJudgeThreshold(parseFloat(e.target.value))}
            />
          </label>

          <div style={{ display: "flex", justifyContent: "flex-end", gap: 10 }}>
            <button type="button" className="btn" onClick={onClose}>
              Cancel
            </button>
            <button type="submit" className="btn btn-ember" disabled={saving}>
              {saving ? "Saving…" : "Save Engine Settings"}
            </button>
          </div>
        </form>
      </div>
    </dialog>
  );
}
