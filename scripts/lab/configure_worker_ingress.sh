#!/usr/bin/env bash
# BUILD ONLY / UNVERIFIED. Trusted owner operation; never an agent tool.
# Private TCP Serve only. Does not change the public password-protected UI,
# configure ACLs, mint credentials or enable a scheduler. Do not run in the
# current build-only/no-testing window.
set -euo pipefail
case "${1:-}" in
  enable|disable) action="$1" ;;
  *) echo 'Expected explicit enable or disable' >&2; exit 1 ;;
esac
performance=false
if [[ "${ARTEX_PERFORMANCE_MODE:-}" == true ]]; then
  python3 -c "import sys;sys.path.insert(0,'scripts/lab');from performance_policy import enabled;assert enabled()"
  performance=true
fi
if [[ ! "${GITHUB_SHA:-}" =~ ^[0-9a-f]{40}$ ]] || { [[ "$performance" != true ]] && [[ "${ARTEX_WORKER_INGRESS_REVIEWED_SHA:-}" != "$GITHUB_SHA" ]]; }; then
  echo 'Private worker ingress requires exact independently reviewed source identity' >&2
  exit 1
fi
if [[ "$performance" != true && "${ARTEX_WORKER_ACL_REVIEWED:-}" != 'true' ]]; then
  echo 'Private worker ACL review is required separately; no broad fallback is provided' >&2
  exit 1
fi
compose="${ARTEX_COMPOSE_FILE:?Explicit reviewed analysis overlay required}"
if [[ "$action" == 'enable' ]]; then
  docker compose -f "$compose" up -d lab-worker-gateway
  docker compose -f "$compose" exec -T tailscale tailscale serve --bg --tcp=8793 tcp://lab-worker-gateway:8793 > /dev/null
  echo 'Private worker TCP Serve configuration requested; reachability and containment remain unverified'
else
  docker compose -f "$compose" exec -T tailscale tailscale serve --tcp=8793 off > /dev/null
  docker compose -f "$compose" stop lab-worker-gateway
  echo 'Private worker ingress disable requested; no other Serve or Funnel port changed'
fi
