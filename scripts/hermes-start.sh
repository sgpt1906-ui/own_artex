#!/bin/sh
# Supervises the Hermes gateway inside the ARTEX app container (root).
set -u
export HERMES_HOME="${HERMES_HOME:-/app/data/hermes}"
export HERMES_RUNTIME_DIR="${HERMES_RUNTIME_DIR:-/opt/hermes/home/tools}"
HERMES_BIN="/root/.local/bin/hermes"
mkdir -p "$HERMES_HOME"
if [ ! -f "$HERMES_HOME/config.yaml" ]; then
  cp /app/hermes-config.template.yaml "$HERMES_HOME/config.yaml"
fi
rm -f /run/hermes.stopping
hp=0
cleanup() {
  touch /run/hermes.stopping 2>/dev/null || true
  if [ -n "$hp" ] && [ "$hp" -gt 0 ]; then
    kill -TERM "$hp" 2>/dev/null || true
    wait "$hp" 2>/dev/null || true
  fi
  exit 0
}
trap cleanup TERM INT
while :; do
  echo "[hermes] gateway starting (HERMES_HOME=$HERMES_HOME)" >&2
  "$HERMES_BIN" gateway run --quiet &
  hp=$!
  echo "$hp" > /run/hermes.pid
  wait "$hp"
  code=$?
  [ -f /run/hermes.stopping ] && exit 0
  echo "[hermes] gateway exited ($code); restarting in 2s" >&2
  sleep 2
done
