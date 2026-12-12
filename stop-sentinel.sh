#!/usr/bin/env bash
# Stop local Neon-Board-Sentinel API + Vite UI cleanly (zero persistent leftovers)
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
RUN_DIR="$ROOT_DIR/.local-run"

for name in ui api; do
  PID_FILE="$RUN_DIR/$name.pid"
  if [[ -f "$PID_FILE" ]]; then
    PID="$(cat "$PID_FILE")"
    if kill -0 "$PID" 2>/dev/null; then
      kill "$PID" 2>/dev/null || true
      echo "Stopped sentinel $name (pid $PID)"
    fi
    rm -f "$PID_FILE"
  fi
done

rm -f "$RUN_DIR/vite.stdin"
echo "Neon-Board-Sentinel stopped cleanly."
