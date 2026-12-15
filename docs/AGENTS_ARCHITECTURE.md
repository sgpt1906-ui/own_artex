# own_artex Architecture & Agent Guide

This repository (`sgpt1906-ui/own_artex`) started from upstream [`BaaRai/ARTEX`](https://github.com/BaaRai/ARTEX) commit `490b4e68310ab28babc52a3db6db1a1b4e7117ed` and now includes upstream `main` through `ce046429b50b1993ab51873bd902e421d3bdd4ae` (14 December 2026), with the deployment-specific additions described here: ephemeral 6-hour GitHub Actions compute, prebuilt GHCR container images, encrypted Google Drive persistence, Tailscale Funnel ingress, and tuned Numes `deepseek/deepseek-v4.1-flash:free` multi-key execution.

## 1. Targeted Upstream Fixes Carried in This Repo

1. **Preserve explicit `reasoning_effort = "none"` in the LLM UI (`web/src/lib/llm-profile-select.ts`, `web/src/app/(main)/system/llm/page.tsx`)**
   - Upstream `BaaRai/Norma` omits `reasoning_effort` when the stored string is `""` (`json:"reasoning_effort,omitempty"`), which causes `api.numes.ai` to default to `"high"` reasoning (slow ~125s HTTP 524 timeouts).
   - Previously, the UI `<Select>` used `"none"` as its sentinel for `""` ("Not sent (default)"), making it impossible to send literal `"none"`.
   - Fix: UI sentinel is now `"__unset__"` (`UNSET`), and `"none"` is an explicit selectable option that stores and transmits `"none"`. Tested via `web/src/lib/llm-profile-select.test.mjs`.

2. **Honor `X-Forwarded-Proto: https` from trusted reverse proxies (`server/auth.go`, `server/server.go`, `server/cors_test.go`)**
   - Previously `originMatchesRequest` only checked `r.TLS != nil`, rejecting HTTPS `Origin` headers behind a TLS-terminating proxy (`Tailscale Funnel`) with CORS `403`.
   - Fix: `Server.cors` now checks `originMatchesRequestWithHTTPS(r, s.isHTTPS(r))`, where `s.isHTTPS(r)` honors `X-Forwarded-Proto: https` **only** when the peer IP matches `ARTEX_TRUSTED_PROXIES`. Tested via `TestServerCorsHonorsTrustedHTTPSProxy`.

## 2. Container & Network Topology (`docker-compose.deploy.yml`)

| Service | Purpose | Networks | Exposed Ports |
| :--- | :--- | :--- | :--- |
| `postgres` | PostgreSQL 16 state (`pgdata`) | `artex_backend` (internal) | None |
| `artex` | Go backend + embedded Next.js UI + `./data`, `./keys`, `./skills` | `artex_backend`, `runner-net`, `artex_front`, `capture-net` | `127.0.0.1:8787`, `127.0.0.1:8788` |
| `artex-runner` | Per-task Docker sandbox orchestrator (`/var/run/docker.sock`); drops all capabilities except `CHOWN` | `runner-net` (internal) | None |
| `artex-worker` / `artex-egress-proxy` | Per-task worker & egress proxy images (`build-only` profile); optional capture CA/recording chain | Worker: `artex-task-<id>` only; proxy: task network + `egress-net`, plus `capture-net` while capture is enabled | None |
| `tailscale` | Userspace Tailscale Funnel/Serve proxy (`172.28.0.10`) | `artex_front` (`172.28.0.0/24`) | Funnel/Serve -> `http://artex:8787` |

**Key security invariants:**
- The live workflow writes `ARTEX_SANDBOX=required` and `ARTEX_STATEFUL_GUARD=on`. Required mode fails closed if the Docker runner is unavailable; it never silently falls back to local host execution. `ARTEX_SANDBOX=off` is an explicit degraded mode and is not used by the live-session workflow.
- The per-task runner is the only service with `/var/run/docker.sock`; it drops all capabilities except `CHOWN`, has `no-new-privileges`, and receives neither the panel's keys nor the Tailscale credentials.
- `capture-net` is internal. When capture is enabled, a scoped task proxy may chain through the ARTEX recorder and its public CA is mounted read-only into that worker; without capture, the proxy dials targets directly. Capture does not expand the task's approved egress scope.
- `ARTEX_TRUSTED_PROXIES=172.28.0.10/32` trusts **only** the `tailscale` sidecar IP—never `127.0.0.1/8`—so local agent processes cannot spoof `X-Forwarded-*` headers.
- `tailscale` has zero mounts to `./data`, `./keys`, `./skills`, `.env`, or `/var/run/docker.sock`, and is not on `artex_backend`, `runner-net`, or `capture-net`.
- `ARTEX_SECRET_KEY` is left unset in Compose so `keys/secret.key` (persisted inside the encrypted Drive archive) stays canonical across ephemeral runners.
- Password login (`username: ARTEX`) requires a `12..72`-byte password (`server/auth.go`: `minPasswordRunes = 12`, `maxPasswordBytes = 72`).

## 3. State Persistence & Lifecycle (`scripts/snapshot_manager.py`)

Snapshots are stored in Google Drive (`gdrive:own_artex_state` by default) as `age`-encrypted archives (`snapshots/<timestamp>-<kind>/`):
- `db.dump.age` (`pg_dump --format=custom --no-owner --no-privileges`)
- `fs.tar.zst.age` (or `.tar.gz.age` fallback) containing `data/`, `keys/`, `skills/`
- `manifest.json` with SHA-256 checksums for every payload, verified on `restore`.

**Anti-clobber & single-writer protections:**
- `run-artex.yml` uses `concurrency: group: own-artex-live-session` (`cancel-in-progress: false`).
- `restore` refuses to proceed with an empty database if the Drive remote has no snapshots unless `--confirm-fresh-install` is passed, and fails immediately on checksum/decryption error.
- `run-artex.yml` touches `/tmp/artex-restore-ok` only after `restore` succeeds; the `if: always()` teardown step skips saving if restore failed so a broken run never overwrites valid backups.
- Periodic checkpoints run every `10` minutes while ARTEX stays live (MVCC `pg_dump`). On timeout (`345m`, leaving 15m margin before GitHub's `360m` cap) or `Stop & Save` (`stop-artex.yml` -> `control/stop-requested.json`), `artex` stops cleanly before the final snapshot.

## 4. Tuned LLM & Concurrency Configuration

Derived strictly from raw request logs in `/tmp/arena-coding-uploads/index.html` (`docs/NUMES_PERFORMANCE.md`):
- `config/numes-optimized-profile.json`: `format: "openai"`, `base_url: "https://api.numes.ai/api/v1"`, `model: "deepseek/deepseek-v4.1-flash:free"`, `reasoning_effort: "none"`, `streaming: true`, `max_tokens: 3072`, `context_window_k: 896`, `rate_per_second: 3`, `rate_per_minute: 180`.
- `config/numes-settings.json`: `workers: 4`, `task_concurrency_enabled: true`, `task_concurrency_limit: 2`, `llm_pool_enabled: true`, `llm_pool_bind_fallback: true`.
- `scripts/bootstrap-artex.py`: Waits for `/api/ready`, initializes `/api/auth/init` using the container's one-time setup token (or logs in via `/api/auth/login`), verifies unauthenticated `/api/llm/profiles` returns `401`, and idempotently configures the primary Numes profile, `EXTRA_API_KEYS_JSON` failover pool, and concurrency settings **before** Tailscale exposes the UI.

## 5. Workflows

| Workflow | Trigger | Purpose |
| :--- | :--- | :--- |
| `.github/workflows/ci.yml` | Push / PR / manual | Upstream Go, Web (Biome, `tsc`, unit tests, static build), Shell (`shellcheck`), and Python tests (including `test-numes-config.py` and `test_snapshot_restore.py`). |
| `.github/workflows/build-image.yml` | Push to `main` / manual | Builds & pushes the 4 stateless images (`own_artex*`) to `ghcr.io/<owner>/...` after verifying no secrets are in git or Docker context. |
| `.github/workflows/run-artex.yml` | Manual (`workflow_dispatch`) | Restores Drive state -> boots Postgres/Runner/ARTEX -> bootstraps auth/LLM -> opens Tailscale Funnel/Serve -> 10m checkpoints + stop-signal polling up to 345m -> quiesced final save (`if: always()`). |
| `.github/workflows/stop-artex.yml` | Manual (`workflow_dispatch`) | Writes `control/stop-requested.json` to Drive so the active `run-artex.yml` session saves and shuts down gracefully within ~15s. |
