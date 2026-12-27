# Autonomous ARTEX workflow design

Goal: an unattended, self-healing ARTEX bounty pipeline that survives the
6-hour GitHub Actions limit, persists all state to Drive, and maximizes output on
free model endpoints.

## Session lifecycle (implemented)
1. `run-artex.yml` restores encrypted state from Drive (`gdrive:own_artex_state`)
   or an explicit emergency rescue (`restore_emergency_id`).
2. Starts the ARTEX root container, registers labs MCP, exposes:
   - Tailscale HTTP: `http://artex-http.<tailnet>.ts.net`
   - Arena Ops Bridge over Drive control files (see `docs/ARENA_OPS_BRIDGE.md`)
   - temporary public tunnels (tunnelmole + localhost.run) saved to
     `public-urls.txt`
3. Applies `power-up-artex.py` (custom tools, skills, task templates, MCP
   duplicate cleanup) and starts `toolchain-bootstrap.sh` in background
   (persistent Go + scanners under `/app/data/toolchain`).
4. Watch loop takes an immediate first checkpoint, then periodic checkpoints,
   saves a final snapshot at the end, and tears down.
5. `auto-continue.yml` reacts to a successful session completion and dispatches
   the next 6h session automatically ONLY when BOTH markers say yes:
   `control/auto-continue.enabled` exists and `control/auto-continue.off` does
   not. Control it per session with the `auto_continue` checkbox on the Run
   workflow form (default false), or anytime with the `Control Auto-Continue`
   workflow (`status` / `enable` / `disable`). Manual Stop & Save writes the
   pause marker.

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

## Whole-workflow brainstorm: fully autonomous + free-model performance

### 1) Autonomous control plane (mostly implemented)
- Session runner survives the 6h cap via `auto-continue.yml`; manual Stop &
  Save pauses it with `control/auto-continue.off`; manual start clears pause.
- State is safe only if Drive checkpoints land. Current verified cadence:
  ~24 min per 8.8 GB snapshot (pg_dump ~13 min + age/encrypt + 9×1 GiB part
  uploads ~10 min), 20 min interval after completion, 50 min timeout.
  Expect back-to-back coverage during a 6h session.
- Add optional nightly scope watcher + backlog verifier once free-model
  provider is configured (keep `apply_numes_config=false` until user sets it).
- Add a Drive `session-health.json` written after each successful save
  (snapshot id, size, duration, next due) for faster monitoring.

### 2) Model fleet strategy on free endpoints
- Use one strong long-context free model (current default:
  `deepseek/deepseek-v4.1-flash:free` via Numes `https://api.numes.ai/api/v1`)
  for planner / verifier / reporter, and a second free model in the pool for
  failover when the first hits 429/timeout. Verify model IDs via
  `/api/llm/models`; do not invent IDs.
- Settings that help free quotas: workers=4, task concurrency=2, LLM pool +
  bind fallback, traffic capture/agent traffic binding enabled for evidence,
  llm_record on, noa_compaction on, balanced noise profile, triage minimum
  confidence 0.5.
- Reduce token burn: deterministic recon/scanners first; access_matrix /
  jwt_lab / param_miner / graphql_probe / cache_probe return compact facts;
  verifier re-runs a fresh request instead of trusting worker prose.
- Separate roles/prompts: worker produces raw evidence; verifier tries to
  falsify it; triager applies exclusion rubric + H1 duplicate check; reporter
  writes only from verified evidence. This prevents free-model hallucinated
  reports and raises accepted-report rate.
- Keep context small per call: cap traffic bodies, diff JSON responses, batch
  triage, dedupe before LLM calls. Use low temperature (0.2) and max_tokens
  3072. Retry transient 429/5xx with backoff; never let one model outage stall
  all tasks.

### 3) Bounty lifecycle automation
- Scope intake: `h1` tool spans programs/policy/scopes/scope_check; store
  program handles in Drive; scope-diff watcher creates a recon task only for
  newly added in-scope assets.
- Verification gate: finding cannot become report until a fresh recorded
  request reproduces it; `finding_retests` status must be verified.
- Dedupe: key = host + path + vuln class + root cause; merge duplicates across
  tasks and reference prior task IDs instead of creating 5 findings for one
  leak.
- Triage gate: H1 exclusion list (self-XSS, missing headers/version only,
  open-redirect-only, rate-limit-only), duplicate search via hacktivity, CVSS
  + CWE + structured scope; kill low-value findings before writing reports.
- Reporting: H1 submission pack from evidence; `h1 submit` dry-run default,
  confirm only after scope_check and policy compliance; persist H1 report id
  and status back to findings (new → verified → report-ready → submitted →
  triaged/duplicate/bounty).
- Human touchpoint only for final approval of submissions if desired; keep
  dry-run as default.

### 4) External dependencies still needed
- DNSLog / interactsh server domain + token for blind OOB proofs.
- Rotating egress proxy pool for IP-blocked targets.
- Notification webhook/Telegram channel for task/report alerts.
- HackerOne API credentials (already stored as repo secrets).
- Numes/LLM provider configured by the user for ARTEX bootstrap (do not
  auto-apply beyond the existing explicit bootstrap inputs).

### 5) Reliability/safety guardrails
- Never let a Drive 429 fail the session; warning + retry + error log; parts
  <2 GiB only; retention 5; old rescue backup untouched.
- Validate target scope before any active probe; honor program policy and
  rate limits; h1 submit needs explicit confirmation; secrets never logged.
- Verify autonomous changes with a real session checkpoint (latest.json +
  part hashes), not only unit tests.
