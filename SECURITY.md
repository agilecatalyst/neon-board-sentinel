# Security Charter — Neon-Board-Sentinel

1. **Zero Secret Reading:** File and persistence sensors inspect paths and metadata hashes only. Secret contents (`~/.ssh`, `.env`, API tokens, keychains) are never read, logged, or sent to any LLM.
2. **Loopback Only:** API and database stay bound to `127.0.0.1`. Remote inference URLs are validated against SSRF vectors (OWASP A10: blocks `file://`, `gopher://`, `169.254.0.0/16`, `fe80::/10`, `0.0.0.0`, `metadata.google.internal`).
3. **OWASP LLM01 (Prompt Injection via Telemetry):** Untrusted telemetry strings (command lines, filenames, hostnames) pass through the Prompt-Injection Judge (`enforce` by default), are length-capped and sanitized, and are framed as untrusted JSON data before local LLM reasoning.
4. **No Autonomous Destructive Actions (OWASP LLM06):** Default mode is strictly `observe -> alert -> explain -> propose`. System-critical processes (`launchd`, `kernel_task`, `WindowServer`, `loginwindow`, PID `<= 1`) are hardcoded on an immutable OS denylist.
5. **Human Approval Gate:** LLM-proposed detection rules and Maestro'D threat-model updates never activate automatically — every change requires explicit human approval.
