# Neon-Board-Sentinel

Local-first closed-loop workstation security engine with a warm **Hearthside ("Aan de Haard")** UI:
**Maestro'D Threat Model (what to look for) + Read-Only Runtime Telemetry (what is happening) + Switchable Prompt-Injection Judge + Local LLM Analyst (what it means) = Dynamic Security**.

- **100% local & non-persistent:** Loopback `127.0.0.1` only. Zero root privileges, zero `launchd`/autostart installation, zero autonomous process killing (`response_mode: "observe_only"`), zero cloud egress. Click **Sweep Hearth** or delete `.data/sentinel.db` to reset completely.
- **Pluggable architecture:** Zero-root macOS/cross-platform read-only snapshot sensor (`psutil` + `lsof` + metadata-only directory diffing) out of the box, plus a normalized `POST /events/ingest` API for Wazuh, osquery, or Sysmon/eBPF JSON feeds.
- **Canonicalize-Before-Guard + CPU ONNX Prompt-Injection Judge (OWASP LLM01):** Combines a multi-layer encoding deobfuscator (`confusable-homoglyphs` UTS #39, `anyascii`, Unicode Tag Block `U+E0000..U+E007F`, Base64, Hex, double URL, HTML entities, ROT13, Leetspeak) with an Apache-2.0 CPU ONNX classifier (`protectai/deberta-v3-base-prompt-injection-v2`). Enabled by default (`enforce`), or switchable in the UI to `heuristic_only` or `off` (*Experiment Mode — Own Risk*) for side-by-side live prompt-injection demonstrations.
- **Hearthside Dashboard UI (`127.0.0.1:5174`):** Visual pure-SVG attack-chain graph, 5 one-click harmless Fireside Drills, Judge Evidence card, side-by-side Judge ON vs. Judge OFF comparison, human-approved Rule Proposal Inbox, and live **Maestro'D ThreatModeling** bridge.

## Quick Start

```bash
# 1. Start both Loopback API (127.0.0.1:8095) and Hearthside UI (127.0.0.1:5174)
./start-sentinel.sh

# Open http://127.0.0.1:5174 in your browser

# 2. Stop cleanly anytime
./stop-sentinel.sh
```

## Testing & CLI Drill Lab

```bash
# Run offline unit & adversarial encoding tests
.venv/bin/pytest -q

# Run the harmless /tmp/sentinel-drill/ CLI experiment (Judge ON vs OFF against local LLM)
.venv/bin/python scripts/run_drill.py

# Build production frontend bundle
npm --prefix frontend run build
```

## Closed Loop with Maestro'D ThreatModeling

Neon-Board-Sentinel works standalone out of the box, and pairs natively over local HTTP/JSON with its sister project [**Maestro'D ThreatModeling**](https://github.com/agilecatalyst/maestro-d-threat-modeling) — import live Threat Models (`TM-01..TM-xx`) as runtime detection context and push human-approved findings back.

## License & Credits

Released under the [MIT License](LICENSE).

Co-created by Dirk Verstraete and multiple other alternative intelligences to amplify the implementations. Built for the community — *nullius in verba*.
