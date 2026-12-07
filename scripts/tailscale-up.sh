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
MODE="${TS_EXPOSE_MODE:-serve}" # funnel | serve
case "$MODE" in
  serve|serve-http|funnel) ;;
  *) echo "::error title=tailscale-up::Unsupported exposure mode; no node joined" >&2; exit 1 ;;
esac
# Keep deliberately non-TLS access on a distinct node hostname. A browser
# may have cached HSTS for the previous HTTPS origin; never ask it to bypass
# HSTS/certificate checks or silently downgrade that origin.
if [ "$MODE" = serve-http ]; then
  case "${TS_HOSTNAME:-artex}" in
    *-http) ;;
    *) TS_HOSTNAME="${TS_HOSTNAME:-artex}-http"; export TS_HOSTNAME ;;
  esac
fi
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

# BUILD-ONLY candidate: never enabled implicitly. Certificate-service errors
# remain failures, not a reason to expose unauthenticated HTTP or switch modes.
if [ "$MODE" = "funnel" ] && [ "${TS_PREFETCH_CERTIFICATE:-false}" = "true" ]; then
  python3 scripts/funnel_certificate.py --compose-file "$COMPOSE_FILE" >&2
fi

case "$MODE" in
  funnel)
    if ! docker compose -f "$COMPOSE_FILE" exec -T tailscale tailscale funnel --bg "$TARGET_URL" >/dev/null 2>&1; then
      echo "::error title=tailscale-up::tailscale funnel failed; verify MagicDNS, HTTPS certificates and ACL nodeAttrs funnel in Tailscale Admin (private output withheld)" >&2
      exit 1
    fi
    ;;
  serve|serve-http)
    # A reused local Tailscale state volume may retain earlier public exposure.
    # Explicitly remove it before creating a tailnet-only listener.
    if ! docker compose -f "$COMPOSE_FILE" exec -T tailscale tailscale funnel reset >/dev/null 2>&1; then
      echo "::error title=tailscale-up::Cannot clear previous exposure; refusing private-readiness claim" >&2
      exit 1
    fi
    private_transport=https
    serve_flags=(--https=443)
    if [ "$MODE" = serve-http ]; then
      private_transport=http
      serve_flags=(--http=80)
      echo "NOTICE: Explicit tailnet-only HTTP; encrypted Tailscale transport, NOT browser HTTPS. Application password remains required." >&2
    fi
    if ! docker compose -f "$COMPOSE_FILE" exec -T tailscale tailscale serve --bg "${serve_flags[@]}" "$TARGET_URL" >/dev/null 2>&1; then
      echo "::error title=tailscale-up::tailscale serve failed (private output withheld)" >&2
      exit 1
    fi
    if ! docker compose -f "$COMPOSE_FILE" exec -T tailscale tailscale serve status --json 2>/dev/null | \
      python3 scripts/serve_policy.py --hostname "$dns_name" --target "$TARGET_URL" --transport "$private_transport"; then
      docker compose -f "$COMPOSE_FILE" exec -T tailscale tailscale serve reset >/dev/null 2>&1 || true
      echo "::error title=tailscale-up::Private Serve verification failed; listener reset requested" >&2
      exit 1
    fi
    ;;
  *)
    echo "::error title=tailscale-up::unknown TS_EXPOSE_MODE=$MODE (expected funnel, serve or serve-http)" >&2
    exit 1
    ;;
esac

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

if [ "$MODE" = serve-http ]; then
  echo "http://${dns_name}"
else
  echo "https://${dns_name}"
fi
