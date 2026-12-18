# ARTEX workflow power-ups (automated each session)

These changes are applied automatically after every `run-artex.yml` startup; they
do not modify saved snapshots or the Drive `emergency/` rescue data.

## Reliability
- Periodic snapshot save timeout: 40 min; final save: 40 min; session end is capped
  at 295 min from job start so ~65 min remain for the final encrypted upload before
  GitHub's 6h limit. No periodic checkpoint is started inside the last 30 min.
- Snapshot temp staging drops large intermediates before `age`/upload, cutting the
  runner disk peak from ~3x to ~2x snapshot size. The runner frees unused
  preinstalled toolchains at startup and clears stale `/tmp/artex-snap-*`.
- `ARTEX_DRIVE_RETENTION=5` keeps the latest 5 snapshots.

## Persistent toolchain (inside the app container)
`scripts/toolchain-bootstrap.sh` runs in the background after startup and installs
into `/app/data/toolchain` (so it is included in Drive snapshots and survives
restores):
- Go (persisted) + Go scanners: `gau`, `naabu`, `dnsx`, `tlsx`, `alterx`,
  `cdncheck`, `interactsh-client`, `amass`
- `graphqlmap`, `FinalRecon`, `theHarvester`
- apt scanners `nikto`, `whatweb`, `wfuzz` (reinstalled on fresh containers if missing)
On every start it re-links binaries into `/usr/local/bin` and sets up
`/usr/local/go`. First install takes several minutes; later starts reuse the
persisted binaries.

## ARTEX power-up (`scripts/power-up-artex.py`)
- Adds custom script tools bound to execution agents: `access_matrix`, `jwt_lab`,
  `bypass_403`, `js_secrets`, `graphql_probe`, `cache_probe`, `race_probe`,
  `takeover_check`, `openapi_map`.
- Creates/binds skills: `idor-bola-matrix`, `auth-jwt-session`, `graphql-testing`,
  `business-logic-races`, `cache-poisoning`, `mobile-api-mapping`, `triage-rubric`,
  `android-surface`, `binary-mobile-analysis`, `hackerone-submission-pack`
  (also bound to `auto`; reporter/retester when present).
- Adds task templates: `H1 Intake — Read-Only Recon & Verification` and
  `Verify → Triage → Report Backlog`.
- Disables duplicate MCP entries (keeps one enabled `labs` server); labs
  registration itself now self-heals duplicates instead of failing startup.

## Still requires external credentials/settings
DNSLog server, proxy pool, notification webhooks, and program-specific H1 API
tokens cannot be invented by automation — configure those in ARTEX settings once
you have the provider/URL/token.
