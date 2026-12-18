# Autonomous ARTEX workflow design

Goal: an unattended, self-healing ARTEX + Hermes bounty pipeline that survives the
6-hour GitHub Actions limit, persists all state to Drive, and maximizes output on
free model endpoints.

## Session lifecycle (implemented)
1. `run-artex.yml` restores encrypted state from Drive (`gdrive:own_artex_state`)
   or an explicit emergency rescue (`restore_emergency_id`).
2. Starts ARTEX + Hermes root container, registers labs MCP, exposes:
   - Tailscale HTTP: `http://artex-http.<tailnet>.ts.net` and Hermes `:8081`
   - temporary public tunnels (tunnelmole + localhost.run) saved to
     `public-urls.txt`
3. Applies `power-up-artex.py` (custom tools, skills, task templates, MCP
   duplicate cleanup) and starts `toolchain-bootstrap.sh` in background
   (persistent Go + scanners under `/app/data/toolchain`).
4. Watch loop takes an immediate first checkpoint, then periodic checkpoints,
   saves a final snapshot at the end, and tears down.
5. `auto-continue.yml` reacts to a successful session completion and dispatches
   the next 6h session automatically unless `control/auto-continue.off` exists.
   A manual Stop & Save writes that pause marker; the next manual start removes
   it.

## Snapshot format (implemented)
- New `direct-v1` snapshots: `tar(data, keys, skills, db.dump, manifest) |
  gzip -1 | age -r ...` -> local `.tar.gz.age`, uploaded in 1 GiB parts
  (`rclone copyto` each; single >5 GiB objects hit Google Drive HTTP 429
  'Sorry' abuse throttling from Action runners). latest.json format v2 lists
  part names/sizes/sha256. Peak runner temp is db.dump + encrypted file; no
  files.tar.gz or bundle.tar staging.
- Restore streams `age -d | gunzip | tar` directly into the workspace, then
  `pg_restore` for Postgres. Legacy `bundle-v1` snapshots remain supported.
- Periodic timeout 50 min; final save timeout 40 min; session end is capped at
  295 min from job start leaving 65 min before GitHub's 6h cutoff. No periodic
  save starts within the last 55 min. Retention keeps the latest 5 snapshots.
- Failed periodic saves upload `/tmp/artex-save.log` to
  `control/last-save-error.txt` for diagnosis.

## Bounty pipeline (implemented)
- Skills: `triage-rubric`, `verification-retest`, `idor-bola-matrix`,
  `auth-jwt-session`, `graphql-testing`, `business-logic-races`,
  `cache-poisoning`, `mobile-api-mapping`, `android-surface`,
  `binary-mobile-analysis`, `asset-discovery-loop`, `hackerone-submission-pack`.
- Tools: `access_matrix`, `jwt_lab`, `bypass_403`, `js_secrets`,
  `graphql_probe`, `cache_probe`, `race_probe`, `takeover_check`,
  `openapi_map`, `param_miner`, `h1` (HackerOne API: programs, policy, scopes,
  `scope_check`, hacktivity duplicate search, dry-run/confirmed submit).
- Templates: `H1 Intake — Read-Only Recon & Verification` and
  `Verify → Triage → Report Backlog`.
- H1 credentials come from GitHub secrets `HACKERONE_API_USERNAME` /
  `HACKERONE_API_TOKEN`, injected via `.env` -> container env only.

## Free-model performance recommendations (Numes)
Keep Numes config manual (`apply_numes_config=false`); when configuring:
- Profile: `deepseek/deepseek-v4.1-flash:free`, base
  `https://api.numes.ai/api/v1`, context 896k, max_tokens 3072,
  rate 3/s + 180/min, retries connect 4 / stream 3.
- Settings: workers=4, task concurrency limit=2, LLM pool enabled + bind
  fallback, traffic capture + agent traffic binding, llm_record, noa_compaction,
  noise_profile=balanced, constraints injected to planner/worker,
  triage_min_confidence=0.5.
- Prefer the free pool for recon/worker bursts and keep a second free model in
  the pool for failover; verify model IDs against `/api/llm/models` before
  changing the active profile.

## Remaining external dependencies (cannot be invented)
- DNSLog / interactsh server domain+token for blind OOB proofs.
- Egress proxy pool (at least one rotating proxy) to avoid IP bans.
- Notification webhook/Telegram channel for task/report alerts.
- HackerOne scopes/duplicate lookup needs the API token user already added.

## Recommended next steps (when configured)
- Automated H1 scope-diff watcher: snapshot program scopes in Drive, create a
  recon task on new in-scope assets.
- Auto-queue `Verify → Triage → Report Backlog` for pending findings at session
  start.
- Periodic self-audit summary (tasks/findings/reports) saved to Drive at
  teardown.
