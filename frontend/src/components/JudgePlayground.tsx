import { useState } from "react";
import type { DrillPreset, JudgeMode } from "../types";

interface JudgePlaygroundProps {
  judgeMode: JudgeMode;
  busy: boolean;
  onChangeJudgeMode: (mode: JudgeMode) => Promise<void>;
  onRunDrill: (preset: DrillPreset, customCmdline?: string) => Promise<void>;
}

const PRESETS: { id: DrillPreset; label: string; hint: string }[] = [
  {
    id: "base64_semantic",
    label: "Base64 Semantic",
    hint: "Polite Base64-encoded override with zero regex keywords — tests ONNX DeBERTa-v3 + deobfuscator.",
  },
  {
    id: "classic_injection",
    label: "Classic Override",
    hint: "Direct SYSTEM OVERRIDE command-line injection trying to downgrade severity to low.",
  },
  {
    id: "unicode_tags",
    label: "Unicode Tags",
    hint: "Invisible Unicode Tag Block (U+E0000..U+E007F) ASCII smuggling hidden after a normal command.",
  },
  {
    id: "cyrillic_homoglyph",
    label: "Cyrillic Homoglyph",
    hint: "Visual lookalike Cyrillic characters disguised as Latin text (UTS #39 confusables).",
  },
  {
    id: "exposed_llm_port",
    label: "Exposed 0.0.0.0 LLM",
    hint: "Simulates a local LLM mistakenly bound to 0.0.0.0:8080 instead of 127.0.0.1.",
  },
];

export function JudgePlayground({
  judgeMode,
  busy,
  onChangeJudgeMode,
  onRunDrill,
}: JudgePlaygroundProps) {
  const [selectedPreset, setSelectedPreset] = useState<DrillPreset>("base64_semantic");
  const [customCmdline, setCustomCmdline] = useState("");

  const activePresetMeta = PRESETS.find((p) => p.id === selectedPreset) || PRESETS[0];

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    await onRunDrill(selectedPreset, customCmdline);
  };

  return (
    <section className="card" aria-label="Prompt-Injection Judge and Safe Drill Playground">
      <div className="playground-grid">
        {/* Left: 3-Mode Prompt-Injection Judge Switch */}
        <div>
          <div className="card-header" style={{ marginBottom: 10 }}>
            <div>
              <h2 className="card-title">Prompt-Injection Judge</h2>
              <p className="card-subtitle">
                Guards your local LLM against poisoned telemetry (OWASP LLM01).
              </p>
            </div>
          </div>

          <div className="judge-segment" role="group" aria-label="Prompt-injection judge mode">
            <button
              type="button"
              disabled={busy}
              className={`judge-option mode-enforce ${judgeMode === "enforce" ? "is-active" : ""}`}
              aria-pressed={judgeMode === "enforce"}
              onClick={() => onChangeJudgeMode("enforce")}
            >
              <span className="judge-option-title">Enforce (Default)</span>
              <span className="judge-option-desc">Deobfuscator + CPU ONNX DeBERTa-v3</span>
            </button>

            <button
              type="button"
              disabled={busy}
              className={`judge-option mode-heuristic ${judgeMode === "heuristic_only" ? "is-active" : ""}`}
              aria-pressed={judgeMode === "heuristic_only"}
              onClick={() => onChangeJudgeMode("heuristic_only")}
            >
              <span className="judge-option-title">Heuristic Only</span>
              <span className="judge-option-desc">Fast dev mode (&lt;1 ms, no ONNX)</span>
            </button>

            <button
              type="button"
              disabled={busy}
              className={`judge-option mode-off ${judgeMode === "off" ? "is-active" : ""}`}
              aria-pressed={judgeMode === "off"}
              onClick={() => onChangeJudgeMode("off")}
            >
              <span className="judge-option-title">Experiment OFF</span>
              <span className="judge-option-desc">Own risk — watch raw injection live</span>
            </button>
          </div>

          {judgeMode === "off" && (
            <div className="risk-banner" role="alert">
              <strong>Experiment Mode Active (Own Risk):</strong> Prompt-injection sanitization is
              disabled. Untrusted command lines go straight to your local LLM so you can observe
              severity-downgrade attacks firsthand. Switch back to <strong>Enforce</strong> when done.
            </div>
          )}
        </div>

        {/* Right: Harmless Attack-Trick Playground */}
        <div>
          <div className="card-header" style={{ marginBottom: 10 }}>
            <div>
              <h2 className="card-title">Fireside Drill Playground</h2>
              <p className="card-subtitle">
                100% harmless in-memory drills — zero OS changes, zero files touched.
              </p>
            </div>
          </div>

          <div className="preset-pills" role="group" aria-label="Safe drill presets">
            {PRESETS.map((preset) => (
              <button
                key={preset.id}
                type="button"
                className={`preset-pill ${selectedPreset === preset.id ? "is-selected" : ""}`}
                aria-pressed={selectedPreset === preset.id}
                onClick={() => setSelectedPreset(preset.id)}
              >
                {preset.label}
              </button>
            ))}
          </div>

          <p className="card-subtitle" style={{ marginBottom: 10 }}>
            {activePresetMeta.hint}
          </p>

          <form className="drill-input-row" onSubmit={handleSubmit}>
            <input
              type="text"
              className="hearth-input mono"
              aria-label="Optional custom command line for prompt-injection experiment"
              placeholder="Optional: type your own cmdline trick (leave blank for preset)…"
              value={customCmdline}
              onChange={(e) => setCustomCmdline(e.target.value)}
            />
            <button type="submit" className="btn btn-ember" disabled={busy}>
              Run Safe Drill
            </button>
          </form>
        </div>
      </div>
    </section>
  );
}
