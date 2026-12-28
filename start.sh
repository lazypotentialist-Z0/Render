#!/usr/bin/env bash
set -Eeuo pipefail

if [[ -z "${OPENCODE_PASSWORD:-}" ]]; then
  echo "ERROR: Set OPENCODE_PASSWORD in Render Environment settings." >&2
  exit 1
fi

PORT="${PORT:-10000}"
OPENCODE_INTERNAL_PORT="${OPENCODE_INTERNAL_PORT:-4096}"
AGENT_INTERNAL_PORT="${AGENT_INTERNAL_PORT:-8787}"
WORKSPACE_ROOT="${WORKSPACE_ROOT:-/data/workspace}"

# The Render disk is mounted at /data at runtime. Prepare persistent folders.
mkdir -p \
  "${WORKSPACE_ROOT}" \
  /data/opencode-config \
  /data/opencode-data \
  /data/opencode-state \
  /data/opencode-cache

chown -R coder:coder /data

cd "${WORKSPACE_ROOT}"

PIDS=()
cleanup() {
  for pid in "${PIDS[@]:-}"; do
    kill -TERM "$pid" 2>/dev/null || true
  done
  wait 2>/dev/null || true
}
trap cleanup EXIT SIGINT SIGTERM

# 1. Start OpenCode on internal port 4096 as unprivileged coder user
echo "Starting OpenCode on 127.0.0.1:${OPENCODE_INTERNAL_PORT}"
gosu coder env \
  HOME=/home/coder \
  XDG_CONFIG_HOME=/data/opencode-config \
  XDG_DATA_HOME=/data/opencode-data \
  XDG_STATE_HOME=/data/opencode-state \
  XDG_CACHE_HOME=/data/opencode-cache \
  opencode serve --hostname 127.0.0.1 --port "${OPENCODE_INTERNAL_PORT}" &
PIDS+=($!)

# 2. Start Sub Zero Render Agent on internal port 8787 as unprivileged coder user
if [[ -n "${AGENT_AUTH_TOKEN:-}" ]]; then
  echo "Starting Sub Zero Render Agent on 127.0.0.1:${AGENT_INTERNAL_PORT} (workspace: ${WORKSPACE_ROOT})"
  gosu coder env \
    HOME=/home/coder \
    HOST=127.0.0.1 \
    PORT="${AGENT_INTERNAL_PORT}" \
    AGENT_AUTH_TOKEN="${AGENT_AUTH_TOKEN}" \
    WORKSPACE_ROOT="${WORKSPACE_ROOT}" \
    SESSION_ISOLATION="${SESSION_ISOLATION:-false}" \
    HAS_PERSISTENT_DISK=true \
    ENABLE_LLM_PROXY="${ENABLE_LLM_PROXY:-true}" \
    node /usr/local/lib/subzero/server.js &
  PIDS+=($!)
else
  echo "WARN: AGENT_AUTH_TOKEN not set; /sz-agent endpoint will remain stopped." >&2
fi

# 3. Start front-door reverse proxy on public Render $PORT (10000)
echo "Starting front-door proxy on 0.0.0.0:${PORT}"
PORT="${PORT}" \
OPENCODE_INTERNAL_PORT="${OPENCODE_INTERNAL_PORT}" \
AGENT_INTERNAL_PORT="${AGENT_INTERNAL_PORT}" \
node /usr/local/lib/subzero/proxy.js &
PIDS+=($!)

# Exit if any critical child dies so Render restarts cleanly
wait -n
exit $?
