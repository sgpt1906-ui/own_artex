#!/usr/bin/env bash
# Bring up the Tailscale sidecar after ARTEX auth is initialized. ARTEX itself
# keeps its configured exposure mode on HTTPS 443; Hermes, when enabled, is a
# separate private-only HTTPS Serve route on 8443. Port 8443 is never Funnelled.
#
# Supports:
#   - TS_AUTHKEY (reusable auth key, simplest)
#   - Optional TS_OAUTH_CLIENT_ID + TS_OAUTH_CLIENT_SECRET (recommended: deletes
#     stale offline nodes matching TS_HOSTNAME so the hostname never drifts to -1,
#     and mints a fresh single-use ephemeral key).
set -euo pipefail
cd "$(dirname "$0")/.."

COMPOSE_FILE="${ARTEX_COMPOSE_FILE:-docker-compose.deploy.yml}"
MODE="${TS_EXPOSE_MODE:-funnel}" # funnel | serve | serve-http for the ARTEX UI only
HERMES_ENABLED="${ARTEX_HERMES_ENABLED:-0}" # 1 enables private Serve on :8443; never Funnel
HOST_BASE="${TS_HOSTNAME:-artex}"
HERMES_UPSTREAM_URL="http://172.28.0.20:9120"
HERMES_APP_URL="http://172.28.0.20:9120"

case "$HERMES_ENABLED" in
  0|1) ;;
  *) echo "::error title=tailscale-up::ARTEX_HERMES_ENABLED must be 0 or 1" >&2; exit 1 ;;
esac
case "$MODE" in
  funnel|serve|serve-http) ;;
  *) echo "::error title=tailscale-up::unknown TS_EXPOSE_MODE=$MODE (expected funnel, serve or serve-http)" >&2; exit 1 ;;
esac
if [ "$MODE" = "serve-http" ]; then
  case "$HOST_BASE" in *-http) ;; *) HOST_BASE="${HOST_BASE}-http" ;; esac
  export TS_HOSTNAME="$HOST_BASE"
  echo "NOTICE: Explicit tailnet-only HTTP over Tailscale (no browser TLS certificate); application password remains required." >&2
fi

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

# Reserve HTTPS :8443 for ARTEX's private Hermes route. Inspect the full status
# before mutating it; only the recognized Hermes route may be removed. Removing
# that per-port Serve route also removes its Funnel permission. Never use
# `serve reset`, which would also erase the ARTEX :443 route.
serve_before="$(docker compose -f "$COMPOSE_FILE" exec -T tailscale tailscale serve status --json 2>/dev/null)" || {
  echo "::error title=tailscale-up::could not read Serve configuration for the reserved Hermes port" >&2
  exit 1
}
cleanup_decision="$(printf '%s' "$serve_before" | python3 scripts/verify_tailscale_hermes_route.py \
  --mode cleanup --upstream "$HERMES_UPSTREAM_URL" --hostname "$dns_name" 2>/dev/null)" || {
  echo "::error title=tailscale-up::port 8443 has a conflicting Serve route; ARTEX refused to overwrite it" >&2
  exit 1
}
case "$cleanup_decision" in
  REMOVE_HERMES_ROUTE)
    if ! docker compose -f "$COMPOSE_FILE" exec -T tailscale tailscale serve --bg --https=8443 off >/dev/null 2>&1; then
      echo "::error title=tailscale-up::could not remove the prior private Hermes Serve route" >&2
      exit 1
    fi
    ;;
  NO_HERMES_ROUTE) ;;
  *) echo "::error title=tailscale-up::invalid private Hermes route cleanup state" >&2; exit 1 ;;
esac

TARGET_URL="${ARTEX_UPSTREAM_URL:-http://172.28.0.20:8787}"

if ! docker compose -f "$COMPOSE_FILE" exec -T tailscale wget -qO- "${TARGET_URL}/api/ready" >/dev/null 2>&1; then
  echo "::error title=tailscale-up::tailscale sidecar cannot reach the ARTEX readiness endpoint over artex_front" >&2
  exit 1
fi

case "$MODE" in
  funnel)
    if ! docker compose -f "$COMPOSE_FILE" exec -T tailscale tailscale funnel --bg "$TARGET_URL" >/dev/null 2>&1; then
      echo "::error title=tailscale-up::tailscale funnel failed; verify MagicDNS, HTTPS certificates and ACL nodeAttrs funnel in Tailscale Admin (private output withheld)" >&2
      exit 1
    fi
    ;;
  serve)
    if ! docker compose -f "$COMPOSE_FILE" exec -T tailscale tailscale serve --bg "$TARGET_URL" >/dev/null 2>&1; then
      echo "::error title=tailscale-up::tailscale serve failed (private output withheld)" >&2
      exit 1
    fi
    ;;
  serve-http)
    if ! docker compose -f "$COMPOSE_FILE" exec -T tailscale tailscale serve --bg --http=80 "$TARGET_URL" >/dev/null 2>&1; then
      echo "::error title=tailscale-up::tailscale serve --http=80 failed; this mode avoids the failing Tailscale HTTPS certificate service and requires your device to be on the tailnet" >&2
      exit 1
    fi
    ;;
  *)
    echo "::error title=tailscale-up::unknown TS_EXPOSE_MODE=$MODE (expected funnel, serve or serve-http)" >&2
    exit 1
    ;;
esac

if [ "$HERMES_ENABLED" = "1" ] && [ "$MODE" = "serve-http" ]; then
  if docker compose -f "$COMPOSE_FILE" exec -T tailscale tailscale serve --bg --http=8081 "$HERMES_UPSTREAM_URL" >/dev/null 2>&1; then
    echo "NOTICE: Hermes is available over tailnet HTTP on port 8081" >&2
  else
    echo "::warning title=tailscale-up::Hermes tailnet HTTP on 8081 could not be configured; use its public tunnel link" >&2
  fi
elif [ "$HERMES_ENABLED" = "1" ]; then
  hermes_http_code="$(docker compose -f "$COMPOSE_FILE" exec -T artex \
    curl -sS -o /dev/null -w '%{http_code}' --max-time 5 "${HERMES_APP_URL}/" 2>/dev/null)" || {
      echo "::error title=tailscale-up::private Hermes Webapp is not listening on its internal interface" >&2
      exit 1
    }
  case "$hermes_http_code" in
    200|302|401) ;;
    *) echo "::error title=tailscale-up::private Hermes Webapp readiness probe failed (HTTP=${hermes_http_code:-unknown})" >&2; exit 1 ;;
  esac
  if ! docker compose -f "$COMPOSE_FILE" exec -T tailscale tailscale serve --bg --https=8443 "$HERMES_UPSTREAM_URL" >/dev/null 2>&1; then
    echo "::error title=tailscale-up::private HTTPS Serve configuration failed on port 8443" >&2
    exit 1
  fi
  hermes_serve_status="$(docker compose -f "$COMPOSE_FILE" exec -T tailscale tailscale serve status --json 2>/dev/null)" || {
    echo "::error title=tailscale-up::could not verify the private Hermes Serve configuration" >&2
    exit 1
  }
  if ! verified_route="$(printf '%s' "$hermes_serve_status" | python3 scripts/verify_tailscale_hermes_route.py \
    --mode enabled --upstream "$HERMES_UPSTREAM_URL" --hostname "$dns_name" 2>/dev/null)" || [ "$verified_route" != "PRIVATE_HERMES_SERVE_OK" ]; then
    echo "::error title=tailscale-up::private Hermes route verification failed; 8443 must be Serve-only with Funnel disabled" >&2
    exit 1
  fi
  hermes_funnel_status="$(docker compose -f "$COMPOSE_FILE" exec -T tailscale tailscale funnel status --json 2>/dev/null)" || {
    echo "::error title=tailscale-up::could not verify Funnel status for the private Hermes route" >&2
    exit 1
  }
  if ! verified_funnel_route="$(printf '%s' "$hermes_funnel_status" | python3 scripts/verify_tailscale_hermes_route.py \
    --mode enabled --upstream "$HERMES_UPSTREAM_URL" --hostname "$dns_name" 2>/dev/null)" || [ "$verified_funnel_route" != "PRIVATE_HERMES_SERVE_OK" ]; then
    echo "::error title=tailscale-up::Funnel status does not confirm the Hermes route is private-only" >&2
    exit 1
  fi
else
  hermes_serve_status="$(docker compose -f "$COMPOSE_FILE" exec -T tailscale tailscale serve status --json 2>/dev/null)" || {
    echo "::error title=tailscale-up::could not verify the disabled Hermes route state" >&2
    exit 1
  }
  if ! disabled_route="$(printf '%s' "$hermes_serve_status" | python3 scripts/verify_tailscale_hermes_route.py \
    --mode disabled --upstream "$HERMES_UPSTREAM_URL" --hostname "$dns_name" 2>/dev/null)" || [ "$disabled_route" != "HERMES_ROUTE_DISABLED" ]; then
    echo "::error title=tailscale-up::Hermes Serve route remains configured while ARTEX_HERMES_ENABLED=0" >&2
    exit 1
  fi
  hermes_funnel_status="$(docker compose -f "$COMPOSE_FILE" exec -T tailscale tailscale funnel status --json 2>/dev/null)" || {
    echo "::error title=tailscale-up::could not verify Funnel status for the disabled Hermes route" >&2
    exit 1
  }
  if ! disabled_funnel_route="$(printf '%s' "$hermes_funnel_status" | python3 scripts/verify_tailscale_hermes_route.py \
    --mode disabled --upstream "$HERMES_UPSTREAM_URL" --hostname "$dns_name" 2>/dev/null)" || [ "$disabled_funnel_route" != "HERMES_ROUTE_DISABLED" ]; then
    echo "::error title=tailscale-up::Funnel status still reports a Hermes route while ARTEX_HERMES_ENABLED=0" >&2
    exit 1
  fi
fi

if [ "$MODE" = "funnel" ]; then
  pub_deadline=$(( $(date +%s) + 90 ))
  pub_ok=0
  last_code=""
  while [ "$(date +%s)" -lt "$pub_deadline" ]; do
    if last_code="$(curl -s -o /dev/null -w '%{http_code}' --max-time 10 "https://${dns_name}/api/ready")"; then
      curl_exit=0
    else
      curl_exit=$?
    fi
    if [ "$last_code" = "200" ]; then
      pub_ok=1
      break
    fi
    sleep 3
  done
  if [ "$pub_ok" -ne 1 ]; then
    [[ "$last_code" =~ ^[0-9]{3}$ ]] || last_code=unknown
    case "${curl_exit:-unknown}" in
      0|6|7|28|35|60) ;;
      *) curl_exit=other ;;
    esac
    # Only coarse booleans/categories leave the diagnostic process. Its input
    # may contain a private hostname/status and must never be echoed.
    docker compose -f "$COMPOSE_FILE" exec -T tailscale tailscale funnel status --json 2>/dev/null | \
      ARTEX_FUNNEL_HOST="$dns_name" python3 scripts/funnel_diagnostics.py >&2 || true
    echo "::error title=tailscale-up::Funnel readiness failed (HTTP=${last_code}, curl_exit=${curl_exit}); private URL and status output withheld" >&2
    exit 1
  fi
fi

if [ "$MODE" = "serve-http" ]; then
  echo "http://${dns_name}"
else
  echo "https://${dns_name}"
fi
