# Neon-Board-Sentinel

Local-first closed-loop workstation security engine: **Maestro'D Threat Model (what to look for) + Read-Only Runtime Telemetry (what is happening) + Switchable Prompt-Injection Judge + Local LLM Analyst (what it means) = Dynamic Security**.

- **100% local & non-persistent:** No root privileges, no `launchd`/autostart installation, no autonomous process killing, no cloud calls. Delete `.data/sentinel.db` to reset completely.
- **Pluggable architecture:** Zero-root macOS/cross-platform read-only snapshot sensor out of the box, plus a normalized `POST /events/ingest` API for Wazuh, osquery, or Sysmon/eBPF JSON feeds.
- **Switchable Prompt-Injection Judge (OWASP LLM01):** Combines a sub-millisecond deterministic scanner with an Apache-2.0 CPU ONNX classifier (`protectai/deberta-v3-base-prompt-injection-v2`). Enabled by default (`enforce`), or toggleable to `off` (*Experiment Mode — Own Risk*) to test live what happens when adversarial process command lines reach your local LLM unfiltered.
- **Closed loop with Maestro'D ThreatModeling:** Imports a Maestro'D Threat Model JSON (`TM-01..TM-xx`) as detection context and pushes human-approved runtime findings back via `PATCH /threat-designer/{id}/threats`.

## Quick Start (Phase 1 — Backend & Safe Drill)

```bash
# 1. Run unit & adversarial tests
.venv/bin/pytest -q

# 2. Run the harmless /tmp/sentinel-drill/ lab (compares Judge ON vs OFF live against your local LLM)
.venv/bin/python scripts/run_drill.py

# 3. Start local API on 127.0.0.1:8095
PYTHONPATH=backend .venv/bin/uvicorn sentinel.app:app --host 127.0.0.1 --port 8095
```
