#!/usr/bin/env bash
set -Eeuo pipefail

if [[ -z "${OPENCODE_PASSWORD:-}" ]]; then
  echo "ERROR: Set OPENCODE_PASSWORD in Render Environment settings." >&2
  exit 1
fi

PORT="${PORT:-10000}"

# The Render disk is mounted at /data at runtime. Prepare persistent folders.
mkdir -p \
  /data/workspace \
  /data/opencode-config \
  /data/opencode-data \
  /data/opencode-state \
  /data/opencode-cache

chown -R coder:coder /data

echo "Starting OpenCode on 0.0.0.0:${PORT}"
echo "Workspace: /data/workspace"

cd /data/workspace

# Run the actual coding service as an unprivileged user.
exec gosu coder env \
  HOME=/home/coder \
  XDG_CONFIG_HOME=/data/opencode-config \
  XDG_DATA_HOME=/data/opencode-data \
  XDG_STATE_HOME=/data/opencode-state \
  XDG_CACHE_HOME=/data/opencode-cache \
  opencode serve --hostname 0.0.0.0 --port "${PORT}"
