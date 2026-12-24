#!/usr/bin/env bash
# Bring up the Tailscale sidecar after ARTEX auth is initialized. ARTEX is
# exposed over tailnet-only HTTP (Tailscale Serve --http=80); Hermes, when
# enabled, is a separate tailnet-only HTTP Serve route on 8081; emergency
# SSH, when ARTEX_SSH_ENABLED=1, is a tailnet-only TCP Serve on 2222 to
# container :22. No Funnel and no public tunnels: only devices on the
# tailnet can reach ARTEX.
#
# Supports:
#   - TS_AUTHKEY (reusable auth key, simplest)
#   - Optional TS_OAUTH_CLIENT_ID + TS_OAUTH_CLIENT_SECRET (recommended: deletes
#     stale offline nodes matching TS_HOSTNAME so the hostname never drifts to -1,
#     and mints a fresh single-use ephemeral key).
set -euo pipefail
cd "$(dirname "$0")/.."

COMPOSE_FILE="${ARTEX_COMPOSE_FILE:-docker-compose.deploy.yml}"
MODE="serve-http" # enforced: tailnet-only HTTP Serve for the ARTEX UI
HERMES_ENABLED="${ARTEX_HERMES_ENABLED:-0}" # 1 enables private tailnet Serve on :8081
SSH_ENABLED="${ARTEX_SSH_ENABLED:-0}" # 1 enables emergency SSH TCP Serve on 2222
SSH_UPSTREAM_URL="${ARTEX_SSH_UPSTREAM_URL:-tcp://172.28.0.20:22}"
SSH_SERVE_PORT="${ARTEX_SSH_SERVE_PORT:-2222}"
HOST_BASE="${TS_HOSTNAME:-artex}"
HERMES_UPSTREAM_URL="http://172.28.0.20:9120"
HERMES_APP_URL="http://172.28.0.20:9120"

case "$HERMES_ENABLED" in
  0|1) ;;
  *) echo "::error title=tailscale-up::ARTEX_HERMES_ENABLED must be 0 or 1" >&2; exit 1 ;;
esac
case "$SSH_ENABLED" in
  0|1) ;;
  *) echo "::error title=tailscale-up::ARTEX_SSH_ENABLED must be 0 or 1" >&2; exit 1 ;;
esac
if [ -n "${TS_EXPOSE_MODE:-}" ] && [ "$TS_EXPOSE_MODE" != "serve-http" ]; then
  echo "::error title=tailscale-up::TS_EXPOSE_MODE=$TS_EXPOSE_MODE is no longer supported; ARTEX is exposed over tailnet HTTP (serve-http) only" >&2
  exit 1
fi
case "$HOST_BASE" in *-http) ;; *) HOST_BASE="${HOST_BASE}-http" ;; esac
export TS_HOSTNAME="$HOST_BASE"
echo "NOTICE: Explicit tailnet-only HTTP over Tailscale (no browser TLS certificate); application password remains required." >&2

if [ -n "${TS_OAUTH_CLIENT_ID:-}" ] && [ -n "${TS_OAUTH_CLIENT_SECRET:-}" ]; then
  export TS_HOST_BASE="$HOST_BASE"
  export TS_TAG="${TS_OAUTH_TAG:-tag:artex}"
  oauth_key=""
  if oauth_key="$(python3 - <<'PY'
import json, os, re, urllib.parse, urllib.request

cid = os.environ["TS_OAUTH_CLIENT_ID"]
csec = os.environ["TS_OAUTH_CLIENT_SECRET"]
host_base = os.environ["TS_HOST_BASE"]
tag = os.environ["TS_TAG"]

tok_req = urllib.request.Request(
    "https://api.tailscale.com/api/v2/oauth/token",
    data=urllib.parse.urlencode({"client_id": cid, "client_secret": csec}).encode(),
    method="POST",
)
with urllib.request.urlopen(tok_req, timeout=20) as r:
    access_token = json.load(r)["access_token"]

def ts_api(method, path, body=None):
    headers = {"Authorization": f"Bearer {access_token}"}
    data = None
    if body is not None:
        headers["Content-Type"] = "application/json"
        data = json.dumps(body).encode()
    req = urllib.request.Request(f"https://api.tailscale.com/api/v2{path}", data=data, headers=headers, method=method)
    with urllib.request.urlopen(req, timeout=20) as resp:
        raw = resp.read().decode()
        return json.loads(raw) if raw else {}

devices = ts_api("GET", "/tailnet/-/devices").get("devices", [])
pat = re.compile(rf"^{re.escape(host_base)}(-[0-9]+)?(\.|$)")
for d in devices:
    name = d.get("hostname") or d.get("name") or ""
    if pat.match(name) and not d.get("connectedToControl", False):
        try:
            ts_api("DELETE", f"/device/{d['id']}")
        except Exception:
            pass

key_resp = ts_api("POST", "/tailnet/-/keys", {
    "capabilities": {
        "devices": {
            "create": {
                "reusable": False,
                "ephemeral": True,
                "preauthorized": True,
                "tags": [tag],
            }
        }
    },
    "expirySeconds": 3600,
})
print(key_resp["key"])
PY
)"; then
    TS_AUTHKEY="$oauth_key"
    export TS_AUTHKEY
  elif [ -n "${TS_AUTHKEY:-}" ]; then
    echo "WARN: Tailscale OAuth key mint failed; falling back to TS_AUTHKEY" >&2
  else
    echo "ERROR: Tailscale OAuth key mint failed and TS_AUTHKEY is empty" >&2
    exit 1
  fi
fi

if [ -z "${TS_AUTHKEY:-}" ]; then
  echo "::error title=tailscale-up::TS_AUTHKEY (or TS_OAUTH_CLIENT_ID + TS_OAUTH_CLIENT_SECRET) is required" >&2
  exit 1
fi
TS_AUTHKEY="${TS_AUTHKEY//[[:space:]]/}"
export TS_AUTHKEY

if ! docker compose -f "$COMPOSE_FILE" --profile tailscale up -d tailscale >&2; then
  echo "::error title=tailscale-up::Failed to start tailscale container" >&2
  exit 1
fi

deadline=$(( $(date +%s) + 120 ))
dns_name=""
last_state=""
while [ "$(date +%s)" -lt "$deadline" ]; do
  state_json="$(docker compose -f "$COMPOSE_FILE" exec -T tailscale tailscale status --json 2>/dev/null || true)"
  if [ -n "$state_json" ]; then
    last_state="$(python3 -c 'import json,sys
d=json.loads(sys.stdin.read())
print(d.get("BackendState",""))
' <<<"$state_json" 2>/dev/null || true)"
    parsed="$(python3 -c 'import json,sys
d=json.loads(sys.stdin.read())
bs=d.get("BackendState","")
dns=(d.get("Self",{}).get("DNSName","") or "").rstrip(".")
if bs=="Running" and dns:
    print(dns)
' <<<"$state_json" 2>/dev/null || true)"
    if [ -n "$parsed" ]; then
      dns_name="$parsed"
      break
    fi
  fi
  sleep 2
done

if [ -z "$dns_name" ]; then
  case "$last_state" in
    Running|NeedsLogin|NeedsMachineAuth|Stopped|Starting|NoState|InUseOther) ;;
    *) last_state=unknown ;;
  esac
  echo "::error title=tailscale-up::Tailscale node did not reach Running state within 120s (BackendState=${last_state:-unknown}); private logs withheld" >&2
  exit 1
fi

TARGET_URL="${ARTEX_UPSTREAM_URL:-http://172.28.0.20:8787}"

if ! docker compose -f "$COMPOSE_FILE" exec -T tailscale wget -qO- "${TARGET_URL}/api/ready" >/dev/null 2>&1; then
  echo "::error title=tailscale-up::tailscale sidecar cannot reach the ARTEX readiness endpoint over artex_front" >&2
  exit 1
fi

if ! docker compose -f "$COMPOSE_FILE" exec -T tailscale tailscale serve --bg --http=80 "$TARGET_URL" >/dev/null 2>&1; then
  echo "::error title=tailscale-up::tailscale serve --http=80 failed; ARTEX is exposed over tailnet HTTP only and requires your device to be on the tailnet" >&2
  exit 1
fi

if [ "$HERMES_ENABLED" = "1" ]; then
  if docker compose -f "$COMPOSE_FILE" exec -T tailscale tailscale serve --bg --http=8081 "$HERMES_UPSTREAM_URL" >/dev/null 2>&1; then
    echo "NOTICE: Hermes is available over tailnet HTTP on port 8081" >&2
  else
    echo "::warning title=tailscale-up::Hermes tailnet HTTP on 8081 could not be configured" >&2
  fi
fi

if [ "$SSH_ENABLED" = "1" ]; then
  if docker compose -f "$COMPOSE_FILE" exec -T tailscale tailscale serve --bg --tcp="$SSH_SERVE_PORT" "$SSH_UPSTREAM_URL" >/dev/null 2>&1; then
    echo "NOTICE: emergency SSH over tailnet TCP port $SSH_SERVE_PORT -> container :22 (key-only)" >&2
  else
    echo "::warning title=tailscale-up::emergency SSH tailnet TCP serve on $SSH_SERVE_PORT could not be configured" >&2
  fi
fi

echo "http://${dns_name}"
