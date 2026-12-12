"""100% read-only, zero-root host snapshot sensor (psutil + lsof + metadata-only dir watch)."""

from __future__ import annotations

import hashlib
import socket
import subprocess
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

import psutil

from sentinel.models import TelemetryEvent
from sentinel.safety import sanitize_telemetry_text

LLM_PORTS = {8080, 1234, 11434, 8002}


def _collect_lsof_listeners() -> List[Dict[str, Any]]:
    """Read-only listener probe via macOS lsof (works without root for user-owned processes)."""
    try:
        proc = subprocess.run(
            ["lsof", "-nP", "-iTCP", "-sTCP:LISTEN"],
            capture_output=True,
            text=True,
            timeout=5.0,
            check=False,
        )
    except Exception:
        return []

    rows: List[Dict[str, Any]] = []
    for line in proc.stdout.splitlines()[1:]:
        parts = line.split()
        if len(parts) < 9:
            continue
        name = parts[0].replace("\\x20", " ")
        try:
            pid = int(parts[1])
        except ValueError:
            continue
        user = parts[2]
        addr_token = parts[8]
        # Examples: 127.0.0.1:8080, *:1234, [::1]:8080
        if ":" not in addr_token:
            continue
        host_part, port_part = addr_token.rsplit(":", 1)
        host_clean = host_part.strip("[]")
        if host_clean == "*":
            host_clean = "0.0.0.0"
        try:
            port = int(port_part)
        except ValueError:
            continue
        rows.append(
            {
                "process_name": name,
                "pid": pid,
                "user": user,
                "local_addr": host_clean,
                "local_port": port,
            }
        )
    return rows


def collect_readonly_snapshot(
    *,
    watched_dirs: Optional[List[Path]] = None,
    previous_dir_state: Optional[Dict[str, str]] = None,
) -> Tuple[List[TelemetryEvent], Dict[str, Any]]:
    """Take a single non-persistent, 100% read-only host snapshot. NEVER reads file contents."""
    host = socket.gethostname()
    events: List[TelemetryEvent] = []
    proc_count = 0
    llm_listeners: List[Dict[str, Any]] = []

    # 1. Read-only process list (only user-visible metadata)
    for proc in psutil.process_iter(attrs=["pid", "ppid", "name", "username", "cmdline"]):
        proc_count += 1
        info = proc.info
        cmdline_raw = " ".join(info.get("cmdline") or [])
        name = info.get("name") or ""
        # Only emit detailed process_start events for interesting scripting/shell/AI runtimes
        if name.lower() in {"sh", "bash", "zsh", "python", "python3", "python3.13", "node", "curl", "llama-server"}:
            events.append(
                TelemetryEvent(
                    source="macos_readonly_snapshot",
                    event_type="process_start",
                    host=host,
                    pid=info.get("pid"),
                    ppid=info.get("ppid"),
                    process_name=name,
                    cmdline=sanitize_telemetry_text(cmdline_raw, max_len=400),
                    user=info.get("username"),
                )
            )

    # 2. Read-only listening ports via lsof (detects 0.0.0.0 LLM exposure!)
    listeners = _collect_lsof_listeners()
    for row in listeners:
        is_llm_port = row["local_port"] in LLM_PORTS
        if is_llm_port:
            llm_listeners.append(row)
        events.append(
            TelemetryEvent(
                source="macos_readonly_snapshot",
                event_type="network_listen",
                host=host,
                pid=row["pid"],
                process_name=row["process_name"],
                user=row["user"],
                local_addr=row["local_addr"],
                local_port=row["local_port"],
            )
        )

    # 3. Optional metadata-only watched directory diff (stat mtime+size ONLY — zero secret reading!)
    current_dir_state: Dict[str, str] = {}
    for directory in watched_dirs or []:
        if not directory.exists() or not directory.is_dir():
            continue
        for child in directory.iterdir():
            try:
                st = child.stat()
            except OSError:
                continue
            sig = hashlib.sha256(f"{child.name}:{st.st_size}:{st.st_mtime_ns}".encode("utf-8")).hexdigest()[:16]
            key = str(child)
            current_dir_state[key] = sig
            if previous_dir_state is not None and previous_dir_state.get(key) != sig:
                ev_type = "persistence_change" if ("launchagent" in key.lower() or key.endswith(".plist")) else "file_change"
                events.append(
                    TelemetryEvent(
                        source="macos_readonly_snapshot",
                        event_type=ev_type,  # type: ignore[arg-type]
                        host=host,
                        process_name="fs_watcher",
                        file_path=key,
                        metadata={"change": "new" if key not in previous_dir_state else "modified"},
                    )
                )

    summary = {
        "host": host,
        "total_processes_observed": proc_count,
        "listening_ports_observed": len(listeners),
        "llm_listeners": llm_listeners,
        "events_emitted": len(events),
        "dir_state": current_dir_state,
    }
    return events, summary
