# own-artex — simple workflow guide

Two repos:
- `sgpt1906-ui/own_artex` — the app (ARTEX + Hermes + deployment).
- `sgpt1906-ui/Artex-Lab` — the analysis lab containers (static / android / windows).

One session = one GitHub Actions run on `own_artex`. It starts a container with ARTEX
and Hermes (both as root), restores your data from Google Drive, exposes the UIs via
Tailscale, saves checkpoints every 20 minutes, and stops after ~6 hours.

## Start a session

1. GitHub → `sgpt1906-ui/own_artex` → Actions → **Run ARTEX Session (6h)** → **Run workflow**.
2. Branch: `main`. Keep the defaults:
   - `tailscale_mode` = `serve`
   - `image_tag` = `latest`
   - `confirm_fresh_install` = **false** (unless you really want a brand-new empty database)
   - `enable_labs` = true
3. Run. First startup takes ~5–10 minutes (pull images, restore Drive state, start services).
4. While `Run session watch loop` is running, the session is live.

## Open the apps

- ARTEX: https://artex.tail892c7b.ts.net — log in with your ARTEX admin password.
- Hermes Webapp: https://artex.tail892c7b.ts.net:8443 — username `admin`, same ARTEX admin password.
- Tailscale modes (input `tailscale_mode`): `serve-http` (default; plain HTTP over the encrypted tailnet on `http://artex-http.<tailnet>.ts.net`, avoids the Tailscale HTTPS certificate service that fails on GitHub runners — the Tailscale app must be connected on your device), `serve` (tailnet HTTPS, works only when the cert service is healthy), `funnel` (public HTTPS if your tailnet allows Funnel). The current ARTEX URL is also stored at `gdrive:own_artex_state/current-url.txt`.
- In `serve-http` mode Hermes is also served over tailnet HTTP at `http://artex-http.<tailnet>.ts.net:8081` (same Tailscale connection; username admin / ARTEX admin password).
- Public links: with `public_tunnel=true` (default) the workflow also opens public HTTPS tunnel URLs
  (tunnelmole primary + localhost.run backup for ARTEX and Hermes, password-protected) and stores them in
  `gdrive:own_artex_state/public-urls.txt`. They work from any network without Tailscale.
  Set `public_tunnel=false` to disable.

## Stop a session (save first)

Actions → **Stop & Save ARTEX Session** → Run workflow. Within ~1 minute the live session
detects the stop marker, saves a final encrypted snapshot to Google Drive, and exits.
If you do nothing, the session saves and exits on its own at the end of its time limit
(345 minutes max).

## What is saved automatically

- Google Drive `own_artex_state/` (encrypted snapshots of PostgreSQL + `data/` + `keys/` + `skills/`).
  This includes Hermes state (`/app/data/hermes`).
- Restored automatically on the next session start. Checkpoints run every 20 minutes.
- Hermes caches/virtualenvs are regenerated each start (not stored in snapshots).

Not saved (ephemeral): packages you `apt-get install` in the app container, and anything
outside `/app/data`, `/app/keys`, `/app/skills`. Container = fresh on every session.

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
  snapshot age keypair, Numes key, Tailscale creds, lab PAT, Hermes auth secret;
  Artex-Lab: lab Drive config, lab age keypair, GHCR token). Do not paste them anywhere.
- Only one ARTEX session runs at a time (global lock). A lab session is separate but also
  one job per session.
- Hermes LLM provider is configured in the Hermes Webapp if you want to chat with Hermes
  itself; its terminal/workspace works immediately.
