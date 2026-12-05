#!/usr/bin/env bash
# Bring up the Tailscale sidecar cleanly after ARTEX auth is initialized, and
# expose ONLY http://artex:8787 via Funnel (public HTTPS) or Serve (private tailnet).
#
# Supports:
#   - TS_AUTHKEY (reusable auth key, simplest)
#   - Optional TS_OAUTH_CLIENT_ID + TS_OAUTH_CLIENT_SECRET (recommended: deletes
#     stale offline nodes matching TS_HOSTNAME so the hostname never drifts to -1,
#     and mints a fresh single-use ephemeral key).
set -euo pipefail
cd "$(dirname "$0")/.."

COMPOSE_FILE="${ARTEX_COMPOSE_FILE:-docker-compose.deploy.yml}"
MODE="${TS_EXPOSE_MODE:-funnel}" # funnel | serve
HOST_BASE="${TS_HOSTNAME:-artex}"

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
  ts_logs="$(docker compose -f "$COMPOSE_FILE" logs --no-color --tail=15 tailscale 2>&1 | tr '\n' ' ' | sed 's/tskey-[A-Za-z0-9_-]*/[REDACTED]/g' || true)"
  echo "::error title=tailscale-up::Tailscale node did not reach Running state within 120s (BackendState=${last_state:-unknown}): ${ts_logs}" >&2
  exit 1
fi

TARGET_URL="${ARTEX_UPSTREAM_URL:-http://172.28.0.20:8787}"

if ! docker compose -f "$COMPOSE_FILE" exec -T tailscale wget -qO- "${TARGET_URL}/api/ready" >/dev/null 2>&1; then
  echo "::error title=tailscale-up::tailscale sidecar cannot reach ${TARGET_URL}/api/ready over artex_front" >&2
  exit 1
fi

case "$MODE" in
  funnel)
    if ! out="$(docker compose -f "$COMPOSE_FILE" exec -T tailscale tailscale funnel --bg "$TARGET_URL" 2>&1)"; then
      out_clean="$(printf '%s' "$out" | tr '\n' ' ')"
      echo "::error title=tailscale-up::tailscale funnel failed (ensure MagicDNS, HTTPS Certs, and ACL nodeAttrs funnel are enabled in Tailscale Admin): ${out_clean}" >&2
      exit 1
    fi
    ;;
  serve)
    if ! out="$(docker compose -f "$COMPOSE_FILE" exec -T tailscale tailscale serve --bg "$TARGET_URL" 2>&1)"; then
      out_clean="$(printf '%s' "$out" | tr '\n' ' ')"
      echo "::error title=tailscale-up::tailscale serve failed: ${out_clean}" >&2
      exit 1
    fi
    ;;
  *)
    echo "::error title=tailscale-up::unknown TS_EXPOSE_MODE=$MODE (expected funnel or serve)" >&2
    exit 1
    ;;
esac

if [ "$MODE" = "funnel" ]; then
  pub_deadline=$(( $(date +%s) + 90 ))
  pub_ok=0
  last_code=""
  while [ "$(date +%s)" -lt "$pub_deadline" ]; do
    last_code="$(curl -s -o /dev/null -w '%{http_code}' --max-time 10 "https://${dns_name}/api/ready" || true)"
    if [ "$last_code" = "200" ]; then
      pub_ok=1
      break
    fi
    sleep 3
  done
  if [ "$pub_ok" -ne 1 ]; then
    f_status="$(docker compose -f "$COMPOSE_FILE" exec -T tailscale tailscale funnel status 2>&1 | tr '\n' ' ' || true)"
    echo "::error title=tailscale-up::Funnel URL https://${dns_name}/api/ready did not return HTTP 200 within 90s (last status=${last_code:-err}; funnel status=${f_status})" >&2
    exit 1
  fi
fi

echo "https://${dns_name}"
