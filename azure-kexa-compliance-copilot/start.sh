#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PORT="8501"
HOST="${HOST:-localhost}"

clean_cache() {
  find "$ROOT_DIR" -type d -name "__pycache__" -prune -exec rm -rf {} +
  find "$ROOT_DIR" -type f \( -name "*.pyc" -o -name "*.pyo" \) -delete
  find "$ROOT_DIR" -type d -name ".pytest_cache" -prune -exec rm -rf {} +
  find "$ROOT_DIR" -type d -name ".mypy_cache" -prune -exec rm -rf {} +
  find "$ROOT_DIR" -type d -name ".ruff_cache" -prune -exec rm -rf {} +
  rm -rf "$ROOT_DIR/.streamlit/cache"
  rm -rf "${HOME}/.streamlit/cache"
  rm -rf "${HOME}/.cache/streamlit"

  if python3 -m streamlit cache clear >/dev/null 2>&1; then
    :
  elif command -v streamlit >/dev/null 2>&1; then
    streamlit cache clear >/dev/null 2>&1 || true
  fi
}

close_port() {
  if command -v lsof >/dev/null 2>&1; then
    local pids
    pids="$(lsof -tiTCP:"${PORT}" -sTCP:LISTEN || true)"
    if [[ -n "${pids}" ]]; then
      echo "Stopping process(es) on port ${PORT}: ${pids}"
      kill ${pids} >/dev/null 2>&1 || true
      sleep 1

      local remaining_pids
      remaining_pids="$(lsof -tiTCP:"${PORT}" -sTCP:LISTEN || true)"
      if [[ -n "${remaining_pids}" ]]; then
        echo "Force stopping remaining process(es) on port ${PORT}: ${remaining_pids}"
        kill -9 ${remaining_pids} >/dev/null 2>&1 || true
      fi
    fi
  fi
}

STREAMLIT_CMD=()
if python3 -m streamlit --version >/dev/null 2>&1; then
  STREAMLIT_CMD=(python3 -m streamlit)
elif command -v streamlit >/dev/null 2>&1; then
  STREAMLIT_CMD=(streamlit)
else
  echo "Streamlit is not available in the current environment."
  exit 1
fi

clean_cache
close_port

echo "Starting Streamlit on ${HOST}:${PORT}"
echo "Open http://${HOST}:${PORT}"
exec "${STREAMLIT_CMD[@]}" run "$ROOT_DIR/ui.py" \
  --server.address "$HOST" \
  --server.port "$PORT" \
  --server.fileWatcherType poll
