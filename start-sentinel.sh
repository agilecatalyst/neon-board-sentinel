#!/usr/bin/env bash
# Neon-Board-Sentinel — 100% local, non-persistent loopback launcher (API :8095 + UI :5174)
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
RUN_DIR="$ROOT_DIR/.local-run"
mkdir -p "$RUN_DIR"

API_PORT="${SENTINEL_API_PORT:-8095}"
UI_PORT="${SENTINEL_UI_PORT:-5174}"

# Stop any stale instance managed by this script
if [[ -f "$RUN_DIR/api.pid" || -f "$RUN_DIR/ui.pid" ]]; then
  "$ROOT_DIR/stop-sentinel.sh" >/dev/null 2>&1 || true
fi

if [[ ! -x "$ROOT_DIR/.venv/bin/uvicorn" ]]; then
  echo "Error: Python virtualenv not found at $ROOT_DIR/.venv" >&2
  exit 1
fi

if [[ ! -x "$ROOT_DIR/frontend/node_modules/.bin/vite" ]]; then
  echo "Installing frontend dependencies..."
  npm --prefix "$ROOT_DIR/frontend" install
fi

# 1. Start FastAPI on 127.0.0.1:$API_PORT (trap '' HUP avoids macOS SIP nohup env stripping)
(
  trap '' HUP
  cd "$ROOT_DIR"
  export PYTHONPATH="$ROOT_DIR/backend"
  exec "$ROOT_DIR/.venv/bin/uvicorn" sentinel.app:app \
    --host 127.0.0.1 --port "$API_PORT" \
    >"$RUN_DIR/api.log" 2>&1 </dev/null
) &
API_PID=$!
echo "$API_PID" >"$RUN_DIR/api.pid"

# 2. Start Vite UI on 127.0.0.1:$UI_PORT (read-write FIFO keeps Vite stdin open)
FIFO="$RUN_DIR/vite.stdin"
rm -f "$FIFO"
mkfifo "$FIFO"
(
  trap '' HUP
  cd "$ROOT_DIR/frontend"
  export VITE_PROXY_API_TARGET="http://127.0.0.1:$API_PORT"
  exec ./node_modules/.bin/vite --host 127.0.0.1 --port "$UI_PORT" \
    >"$RUN_DIR/ui.log" 2>&1 <>"$FIFO"
) &
UI_PID=$!
echo "$UI_PID" >"$RUN_DIR/ui.pid"

# Wait briefly for API health
for _ in {1..30}; do
  if curl -fsS "http://127.0.0.1:$API_PORT/health" >/dev/null 2>&1; then
    break
  fi
  sleep 0.25
done

echo "Neon-Board-Sentinel is warm and ready by the hearth:"
echo "  Hearthside UI : http://127.0.0.1:$UI_PORT"
echo "  Loopback API  : http://127.0.0.1:$API_PORT/health"
echo "  Logs          : $RUN_DIR/api.log , $RUN_DIR/ui.log"
echo "  Stop anytime  : $ROOT_DIR/stop-sentinel.sh"
