# own-artex — simple workflow guide

Two repos:
- `sgpt1906-ui/own_artex` — the app (ARTEX + deployment).
- `sgpt1906-ui/Artex-Lab` — the analysis lab containers (static / android / windows).

One session = one GitHub Actions run on `own_artex`. For HackerOne-focused
work the same workflow runs a dedup-safe HackerOne bootstrap at startup
(connectivity check, program scope/policy refresh, your report-outcome sync,
dry-run queue preview — see [BOUNTY_SESSION.md](BOUNTY_SESSION.md)).
It starts the ARTEX container as root, restores your data from Google Drive, exposes
the UI via Tailscale, polls the Drive Arena Ops Bridge for operator instructions,
saves checkpoints hourly, and stops after ~6 hours.

## Start a session

1. GitHub → `sgpt1906-ui/own_artex` → Actions → **Run ARTEX Session (6h)** → **Run workflow**.
2. Branch: `main`. Keep the defaults:
   - exposure is always Tailscale HTTP (`serve-http`, tailnet only)
   - `image_tag` = `latest`
   - `confirm_fresh_install` = **false** (unless you really want a brand-new empty database)
   - `enable_labs` = true
3. Run. First startup takes ~5–10 minutes (pull images, restore Drive state, start services).
4. While `Run session watch loop` is running, the session is live.

## Open the apps

- ARTEX: http://artex-http.tail892c7b.ts.net — log in with your ARTEX admin password. Your device must have Tailscale connected (ARTEX is exposed **only** over the tailnet now: Tailscale `serve --http=80`. There are no public tunnels and no Funnel).
- Arena Ops Bridge: no web UI. During a live session Arena reads Drive `control/status.json`, writes `control/arena-ops.json`, and reads `control/arena-ops-result.json` (see [ARENA_OPS_BRIDGE.md](ARENA_OPS_BRIDGE.md)). For persistent whole-environment sessions (configure/repair anything, emergency commands) Arena uses the v2 control daemon — see [ARENA_CONTROL.md](ARENA_CONTROL.md).
- Rotating egress: target-bound container traffic exits through a local Tor gatekeeper with a fresh IP about every 20 seconds (free; account services stay direct) — see [TOR_EGRESS.md](TOR_EGRESS.md). Toggle with the `enable_tor_egress` / `tor_transparent_egress` dispatch inputs.
- The current ARTEX URL is also stored at `gdrive:own_artex_state/current-url.txt`.

## Emergency SSH terminal (optional)

The ARTEX container can run a **key-only SSH server**
(root shell in the same container), exposed **only over your tailnet** as
TCP port `2222` → container `:22`. It is off unless you install a key:

1. On your own machine: `ssh-keygen -t ed25519 -f ~/.ssh/artex-emergency`
2. Put the **public** key (the `.pub` file, one line) into the GitHub repo
   secret **`ARTEX_SSH_AUTHORIZED_KEY`** (own_artex). Never commit or paste
   the private key anywhere in GitHub.
3. Start a session `main` with the rebuilt image (see below). Connect from
   any tailnet device (or an AI agent machine that holds the private key
   and is on your tailnet):

   ```
   ssh -i ~/.ssh/artex-emergency -p 2222 -o StrictHostKeyChecking=accept-new root@artex-http.<your-tailnet>.ts.net
   ```

   Use your session's host from `current-url.txt` / `status.json`. The SSH
   host key is fresh every session (ephemeral container), hence
   `accept-new`. Password login is always disabled; only your key works.
   To turn it off, remove/empty the secret and start the next session.

## Stop a session (save first)

Actions → **Stop & Save ARTEX Session** → Run workflow. Within ~1 minute the live session
detects the stop marker, saves a final encrypted snapshot to Google Drive, and exits.
If you do nothing, the session saves and exits on its own at the end of its time limit
(345 minutes max).

## What is saved automatically

- Google Drive `own_artex_state/` (encrypted snapshots of PostgreSQL + `data/` + `keys/` + `skills/`).
  Legacy agent state under `data/hermes/` restored from older snapshots is excluded from new snapshots so it ages out.
- Restored automatically on the next session start. Checkpoints run every
  `checkpoint_interval_minutes` (default 20m) in two sizes: **quick**
  checkpoints (database + `keys/` only, small and fast) most times, and a
  **full** checkpoint (database + `data/` + `keys/` + `skills/`) every
  `full_checkpoint_every` checkpoints (default 6).
  The final save is always full; if it fails with time remaining, a quick
  DB+keys fallback save is published so important state is safe on Drive.
  A quick snapshot overlays the last full
  snapshot at restore time. If the state fingerprint is unchanged since the
  last published snapshot, the upload is skipped entirely (`UNCHANGED` in
  the log).
- Every publish demotes the previous pointer to **`latest-prev.json`**
  (last known-good) and stores a descriptor sidecar next to the snapshot
  parts, so rollbacks know each snapshot's type, base, and fingerprints.
- Regenerable caches/virtualenvs under legacy agent state are excluded from snapshots.

Not saved (ephemeral): packages you `apt-get install` in the app container, and anything
outside `/app/data`, `/app/keys`, `/app/skills`. Container = fresh on every session.

## Rollback, live status & alerts

- **Rollback:** Actions → **Rollback ARTEX Snapshot** → Run workflow. Pick
  `prev` (default: the last known-good snapshot in `latest-prev.json`), or
  `custom` + a snapshot ID, tick **confirm**, and run. It dry-runs first,
  verifies the target's parts exist on Drive, then swaps the pointers
  (reversible: roll back to `prev` again to undo). The next session
  restores the rolled-back state.
- **Live status:** during a session, `gdrive:own_artex_state/control/status.json`
  is updated at every phase (validating → restoring → running → checkpoints →
  saving-final → completed/failed) with the tailnet URL, restored/published
  snapshot IDs, last checkpoint time/result, consecutive checkpoint failures,
  save errors, HackerOne verdict, power-up and toolchain status. The same
  summary is appended to the GitHub run summary at teardown.
- **Alerts (optional, best-effort):** configure any of —
  `ARTEX_ALERT_WEBHOOK_URL` (secret; receives POST JSON), phone push via
  ntfy (`ARTEX_NTFY_TOPIC` secret; see `docs/BOUNTY_SESSION.md`), Telegram
  (`ARTEX_ALERT_TELEGRAM_BOT_TOKEN` secret + `ARTEX_ALERT_TELEGRAM_CHAT_ID`
  var/secret), or SMTP email (`ARTEX_ALERT_SMTP_HOST/PORT` vars,
  `ARTEX_ALERT_SMTP_USERNAME/PASSWORD` secrets, `ARTEX_ALERT_EMAIL_FROM/TO`
  vars). Alerts fire when **two checkpoints fail in a row**, and at session
  end if the final save fails — critical when no newer snapshot was
  published, warning when a checkpoint already saved the work.

## Use the analysis labs

In ARTEX chat, just ask the agent to use the labs, e.g.:
"Use the labs MCP to start a static lab, upload /app/data/tasks/.../sample.exe, run basic
triage (file, sha256sum, strings, capa, floss), show results, then stop the lab."

- Labs available: `static`, `android`, `windows` (the `labs` MCP tools: `lab_start`,
  `lab_exec`, `lab_upload`, `lab_download`, `lab_checkpoint`, `lab_stop`, `lab_status`,
  `lab_capabilities`, `lab_rebuild`).
- A lab runs in an `Artex-Lab` Actions runner, not inside the app container. First start
  takes ~3–5 minutes.
- Lab files: samples go to `/input` (read-only), work/evidence in `/session`, persistent
  tooling/config in `/state`. State is checkpointed to `gdrive:artex_labs/state/<lab>/`
  and restored in the next lab session. `lab_stop` saves state and ends the session.
- Lab tools are baked in `sgpt1906-ui/Artex-Lab/lab/<lab>/Dockerfile`. To add a tool:
  edit that Dockerfile and run Actions → **Build lab images** (or ask ARTEX `lab_rebuild`).
- Never push samples, evidence, keys or passwords to the public repos.

## Update the app / rebuild images

- Change code on `main` in `own_artex`. Pushing changes to non-doc files starts
  **Build & Push Images** automatically (about 30 minutes for the app image), which
  publishes `:latest`.
- Or run Actions → **Build & Push Images** manually with input `tag=latest`.
- Then start a new session (`image_tag=latest`) — the new image is used.

## Handy facts

- Drive folders: `own_artex_state/` = snapshots + `current-url.txt`; `artex_labs/` = lab
  sessions and persistent lab state. Everything else in Drive is your own storage.
- Secrets live in GitHub repo secrets (own_artex: admin password, Drive rclone config,
  snapshot age keypair, Numes key, Tailscale creds, lab PAT,
  optional `ARTEX_SSH_AUTHORIZED_KEY` (emergency SSH public key);
  Artex-Lab: lab Drive config, lab age keypair, GHCR token). Do not paste them anywhere.
- Only one ARTEX session runs at a time (global lock). A lab session is separate but also
  one job per session.
- There is no in-container chat agent. Arena operates ARTEX from outside through
  the Drive Arena Ops Bridge while ARTEX's own agents/tools/skills run in the container.
