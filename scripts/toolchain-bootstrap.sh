#!/usr/bin/env bash
# Persistent offensive toolchain bootstrap (runs INSIDE the app container as root).
# Installs Go + missing scanners into /app/data/toolchain so they survive Drive
# snapshot restore; re-links /usr/local/bin on every session start.
set -u

TOOLS=/app/data/toolchain
BIN="$TOOLS/bin"
mkdir -p "$TOOLS" "$BIN"

log() { echo "[toolchain $(date -u +%H:%M:%SZ)] $*"; }

arch="$(uname -m)"
case "$arch" in
  x86_64|amd64) GOARCH=amd64 ;;
  aarch64|arm64) GOARCH=arm64 ;;
  *) GOARCH=amd64 ;;
esac
GO_VERSION="${GO_VERSION:-1.26.11}"

if [ ! -x "$TOOLS/go/bin/go" ]; then
  log "installing Go $GO_VERSION ($GOARCH) into $TOOLS/go"
  if curl -fsSL --retry 3 --max-time 600 "https://go.dev/dl/go${GO_VERSION}.linux-${GOARCH}.tar.gz" -o /tmp/go.tgz; then
    rm -rf "$TOOLS/go" "$TOOLS/go.tmp"
    if tar -C "$TOOLS" -xzf /tmp/go.tgz && [ -x "$TOOLS/go/bin/go" ]; then
      :
    else
      log "WARN: Go extract failed"
    fi
    rm -f /tmp/go.tgz
  else
    log "WARN: Go download failed"
  fi
fi
if [ -x "$TOOLS/go/bin/go" ]; then
  ln -sfn "$TOOLS/go" /usr/local/go
  ln -sf "$TOOLS/go/bin/go" /usr/local/bin/go
  ln -sf "$TOOLS/go/bin/gofmt" /usr/local/bin/gofmt
fi

export GOROOT="$TOOLS/go"
export GOBIN="$BIN"
export GOPATH=/tmp/go-path
export GOMODCACHE=/tmp/go-path/pkg/mod
export GOCACHE=/tmp/go-cache
export CGO_ENABLED=0
export GOTOOLCHAIN=auto
export PATH="$BIN:$TOOLS/go/bin:$PATH"

if command -v go >/dev/null 2>&1; then
  log "go: $(go version)"
  # name|module path
  GO_TOOLS="
gau|github.com/lc/gau/v2/cmd/gau@latest
naabu|github.com/projectdiscovery/naabu/v2/cmd/naabu@latest
dnsx|github.com/projectdiscovery/dnsx/cmd/dnsx@latest
tlsx|github.com/projectdiscovery/tlsx/cmd/tlsx@latest
alterx|github.com/projectdiscovery/alterx/cmd/alterx@latest
cdncheck|github.com/projectdiscovery/cdncheck/cmd/cdncheck@latest
interactsh-client|github.com/projectdiscovery/interactsh/cmd/interactsh-client@latest
amass|github.com/owasp-amass/amass/v4/cmd/amass@latest
"
  while IFS='|' read -r name pkg; do
    [ -n "$name" ] || continue
    if [ -x "$BIN/$name" ]; then
      log "$name already present"
      continue
    fi
    log "building $name ($pkg)"
    if timeout 480 go install -ldflags="-s -w" "$pkg" >/tmp/go-install-$name.log 2>&1; then
      log "installed $name"
    else
      log "WARN: failed to build $name: $(tail -c 300 /tmp/go-install-$name.log 2>/dev/null | tr '\n' ' ')"
    fi
  done <<< "$GO_TOOLS"
else
  log "WARN: Go unavailable; skipping Go tools"
fi

# Extra Go utilities (tiny, fast builds; persisted in $BIN like the rest).
# nuclei/httpx/subfinder/katana/ffuf/dalfox/sqlmap are baked into the image
# (Dockerfile tools stage); these complement them for bounty workflows.
EXTRA_GO_TOOLS="
anew|github.com/tomnomnom/anew@latest
qsreplace|github.com/tomnomnom/qsreplace@latest
unfurl|github.com/tomnomnom/unfurl@latest
waybackurls|github.com/tomnomnom/waybackurls@latest
"
if command -v go >/dev/null 2>&1; then
  while IFS='|' read -r name pkg; do
    [ -n "$name" ] || continue
    if [ -x "$BIN/$name" ]; then
      continue
    fi
    log "building $name ($pkg)"
    if timeout 480 go install -ldflags="-s -w" "$pkg" >/tmp/go-install-$name.log 2>&1; then
      log "installed $name"
    else
      log "WARN: failed to build $name: $(tail -c 300 /tmp/go-install-$name.log 2>/dev/null | tr '\n' ' ')"
    fi
  done <<< "$EXTRA_GO_TOOLS"
fi

# nuclei templates: the image bakes them at /opt/nuclei-templates (pinned);
# point nuclei at them when present so first-run template download is unneeded.
if [ -d /opt/nuclei-templates ] && [ ! -e "$HOME/nuclei-templates" ]; then
  ln -sfn /opt/nuclei-templates "$HOME/nuclei-templates" 2>/dev/null || true
  log "linked nuclei templates from /opt/nuclei-templates"
fi

# Small Python/Perl/Ruby scanners. These live in system paths, so install them
# each fresh container if missing (fast, idempotent).
if ! command -v nikto >/dev/null 2>&1 || ! command -v whatweb >/dev/null 2>&1 || ! command -v wfuzz >/dev/null 2>&1; then
  log "installing apt scanners (nikto, whatweb, wfuzz)"
  export DEBIAN_FRONTEND=noninteractive
  apt-get update -qq >/tmp/apt-toolchain.log 2>&1 || true
  apt-get install -y -qq --no-install-recommends nikto whatweb wfuzz >>/tmp/apt-toolchain.log 2>&1 || true
fi

# GraphQLmap (Python)
if [ ! -f "$TOOLS/GraphQLmap/graphqlmap.py" ]; then
  log "cloning GraphQLmap"
  rm -rf "$TOOLS/GraphQLmap"
  git clone --depth 1 https://github.com/swisskyrepo/GraphQLmap.git "$TOOLS/GraphQLmap" >/dev/null 2>&1 || log "WARN: GraphQLmap clone failed"
fi
if [ -f "$TOOLS/GraphQLmap/graphqlmap.py" ]; then
  cat > "$BIN/graphqlmap" <<EOF
#!/bin/sh
exec python3 $TOOLS/GraphQLmap/graphqlmap.py "\$@"
EOF
  chmod +x "$BIN/graphqlmap"
fi

# FinalRecon (Python)
if [ ! -f "$TOOLS/FinalRecon/finalrecon.py" ]; then
  log "cloning FinalRecon"
  rm -rf "$TOOLS/FinalRecon"
  git clone --depth 1 https://github.com/thewhiteh4t/FinalRecon.git "$TOOLS/FinalRecon" >/dev/null 2>&1 || log "WARN: FinalRecon clone failed"
fi
if [ -f "$TOOLS/FinalRecon/finalrecon.py" ]; then
  cat > "$BIN/finalrecon" <<EOF
#!/bin/sh
exec python3 $TOOLS/FinalRecon/finalrecon.py "\$@"
EOF
  chmod +x "$BIN/finalrecon"
fi

# theHarvester via pip into persisted target (best effort)
if ! command -v theHarvester >/dev/null 2>&1; then
  if python3 -c "import sys; sys.path.insert(0, '$TOOLS/py'); import theHarvester" >/dev/null 2>&1; then
    :
  else
    log "installing theHarvester (pip target $TOOLS/py)"
    python3 -m pip install --no-cache-dir --quiet --target "$TOOLS/py" theHarvester >/tmp/pip-theharvester.log 2>&1 || log "WARN: theHarvester pip failed"
  fi
fi
if [ -d "$TOOLS/py/theHarvester" ]; then
  cat > "$BIN/theHarvester" <<EOF
#!/bin/sh
PYTHONPATH=$TOOLS/py exec python3 -m theHarvester "\$@"
EOF
  chmod +x "$BIN/theHarvester"
fi

# Always relink persisted binaries + go into PATH for every fresh container.
for f in "$BIN"/*; do
  [ -e "$f" ] || continue
  bn="$(basename "$f")"
  if [ ! -e "/usr/local/bin/$bn" ] || [ -L "/usr/local/bin/$bn" ]; then
    ln -sf "$f" "/usr/local/bin/$bn" 2>/dev/null || true
  fi
done

log "summary: go=$(command -v go || echo missing) " \
    "gau=$(command -v gau || echo missing) " \
    "naabu=$(command -v naabu || echo missing) " \
    "dnsx=$(command -v dnsx || echo missing) " \
    "tlsx=$(command -v tlsx || echo missing) " \
    "alterx=$(command -v alterx || echo missing) " \
    "cdncheck=$(command -v cdncheck || echo missing) " \
    "interactsh-client=$(command -v interactsh-client || echo missing) " \
    "amass=$(command -v amass || echo missing) " \
    "graphqlmap=$(command -v graphqlmap || echo missing) " \
    "nikto=$(command -v nikto || echo missing) " \
    "whatweb=$(command -v whatweb || echo missing) " \
    "wfuzz=$(command -v wfuzz || echo missing) " \
    "theHarvester=$(command -v theHarvester || echo missing) " \
    "finalrecon=$(command -v finalrecon || echo missing) " \
    "anew=$(command -v anew || echo missing) " \
    "qsreplace=$(command -v qsreplace || echo missing) " \
    "unfurl=$(command -v unfurl || echo missing) " \
    "waybackurls=$(command -v waybackurls || echo missing)"
log "done"
