# Free Rotating Egress (Tor)

Sessions run on ephemeral GitHub-hosted runners, so the whole session shares
one Azure-datacenter public IP — and target services that rate-limit or block
per-IP (for example 100 requests/minute from one address) throttle everything
behind that single address. This feature gives **target-bound container
traffic** a fresh public exit IP about every 20 seconds, for free, with no
credentials and no extra servers: a local **Tor** gatekeeper on the runner.

## How it works

1. A workflow step (after ARTEX is up, before the watch loop) installs `tor`
   on the runner host and starts it via `scripts/tor-egress.py setup`:
   SOCKS on loopback + the docker gateway (`172.28.0.1:9050`), a transparent
   port (`9040`) and DNS port (`5353`), control port on loopback only. Setup first stops any distro `tor` service
(apt auto-starts one binding 9050, which would otherwise block our daemon).
2. With `tor_transparent_egress` on (default), `tor-egress.py apply` installs
   NAT redirect rules on the compose bridges: TCP from the app/sandbox
   containers — and queries to external DNS servers — enter Tor, **except**:
   - private/reserved destinations (internal services stay internal),
   - the Tailscale sidecar's own source address (tailnet stays direct),
   - **account-service IPs** resolved at setup/refresh time (see bypass list).
3. `tor-egress.py rotate` runs forever in the background: every 20 seconds it
   sends Tor `SIGNAL NEWNYM` (new exit for *new* connections), refreshes the
   bypass IP rules, and records the current exit IP in
   `/tmp/tor-egress-status.json`. The watch loop surfaces
   `tor_egress_ip` / `tor_egress_rotated_at` in Drive `control/status.json`.
4. Everything is best-effort and **fail-open**: if apt, bootstrap, or iptables
   fails, the step warns and the session continues on the direct runner IP.

Inputs (Run ARTEX Session form, persisted for auto-continue):
`enable_tor_egress` (default true) and `tor_transparent_egress`
(default true). With transparent off, Tor is still reachable explicitly:
`ALL_PROXY=socks5://172.28.0.1:9050 <tool>` or prefix commands with
`proxychains4` (baked into the app image; conf points at the same SOCKS).

## Bypass list (never rotated)

Account-authenticated traffic deliberately stays on the stable direct IP —
rotating it every 20 seconds looks like account theft, breaks streaming/long-lived
connections, and can lock accounts. Bypassed by resolved IP: LLM providers
(Numes, OpenAI, Anthropic, Google AI, OpenRouter, DeepSeek, xAI, Mistral),
GitHub/GHCR, Google Drive/Storage APIs, HackerOne APIs, Slack webhooks,
package registries (PyPI/npm/Go/Ubuntu/Debian — keeps toolchain installs
fast), and Tailscale control/DERP. Existing connections are never moved:
rotation applies to new connections only (a TCP connection cannot change its
source IP mid-flight).

Consequently, per-IP caps enforced by **LLM providers are handled by pacing,
not hopping**: keep the provider's rate settings under its cap (power-up's
Numes profile already ships tuned rate/concurrency limits when applied), so
requests spread smoothly instead of bursting into 429s. The rotating exit is
for *target* traffic (recon, probing, scanning), where an IP block is a
target-side restriction, not an account one.

## Limits

- **TCP + external DNS only.** UDP/ICMP (ping sweeps, UDP scans) cannot
  traverse Tor and leaves directly (host NAT). Internal names resolve via
  Docker's embedded DNS as before.
- Some targets block Tor exits outright (CAPTCHA walls, 403s). If a target
  misbehaves, check `tor_egress_ip` in `status.json` and consider a dispatch
  with `tor_transparent_egress=false` for that session.
- Tor adds latency and caps per-connection throughput; bulk downloads are
  slower. Rotation every 20s also drops connections that happen to be
  opening at the switch moment (most clients retry).
- The lab runners (`Artex-Lab` repo) are separate machines and are **not**
  covered — they keep their own direct egress.
- Tor state lives in `/var/lib/tor` on the ephemeral runner; nothing Torish
  is written into Drive snapshots.

## Emergency/off switches

- Dispatch with `enable_tor_egress=false` → no Tor, no redirect rules.
- Dispatch with `tor_transparent_egress=false` → Tor SOCKS only.
- Mid-session, on the runner host (via Arena Control `host` target):
  `iptables -t nat -F ARTEX_TOR_EGRESS` stops redirection instantly;
  re-running `python3 scripts/tor-egress.py apply` restores it.
