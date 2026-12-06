# ARTEX runtime integration progress — 6 December 2026

## Implemented this window

- Reconciled a hydrated workspace whose Git index/HEAD had returned to the base
  while implementation files persisted. Fetched and reset the current branch's
  index/HEAD to its own remote tip without deleting or overwriting working files.
- PR #19: opt-in `--enable-lab-preflight` bootstrap flag; exact four-tool discovery;
  additive, verified bindings to pentest/planner/worker; idempotent registration;
  conflicting or owner-disabled registration rejected rather than overwritten.
- PR #20: default-off `enable_lab_preflight` main-workflow input, step-scoped PAT
  injection after successful restore, isolated broker startup, broker-only state
  outside application mounts, consistent SQLite online backup in encrypted
  snapshots and private UID-10002 restore. Credentials are not in the ledger.
- PR #21/#22: narrowed runtime diagnostics and fixed the disposable test's Docker
  loopback-publication issue. Its trusted control plane now has a frontend bridge,
  distinct from the internal database/control network; no sample/guest was joined.
- PR #23: preserve optional Compose profiles and late-bound Tailscale auth during
  generated-configuration resolution; suppress raw private UI-sidecar failure logs.

## Actual proof results

### Real application, disposable state — PASS

https://github.com/sgpt1906-ui/own_artex/actions/runs/47592955727

Runs the published ARTEX application with fresh Postgres, no production/Drive/
tailnet/LLM credentials, and separate broker-only PAT mount. Confirms real API
login, unauthenticated-access rejection, executor-UID MCP discovery, approved
four-tool set, additive agent visibility, idempotency, then executes the client
under the real application's executor UID to dispatch both harmless preflights.

Child runs (both SUCCESS):
- Android: https://github.com/sgpt1906-ui/Artex-Lab/actions/runs/47593112395
- Windows: https://github.com/sgpt1906-ui/Artex-Lab/actions/runs/47593113823

This is not an LLM-driven task or submitted-file analysis. Earlier disposable
attempts failed before registration because the expected host-loopback port was
absent on the internal-only test network. The corrected network test passed.

### Main workflow, restored production state — partial proof

https://github.com/sgpt1906-ui/own_artex/actions/runs/47593200348

Passed real encrypted Drive restore, private broker setup, ARTEX auth and real MCP
registration. UI-sidecar startup failed; watch loop was skipped. The guarded final
encrypted save and teardown SUCCEEDED. This is not a successful complete live
session. PR #23 addresses generated Compose profile/late-bound-secret handling;
its corrected runs are recorded below. No complete public live-session success is claimed.

### Tests and limitations

- 93 local lab tests passed; 7 workflow security checks passed before the last
  UI-sidecar correction. Expanded mocked snapshot integration verifies optional
  broker ledger save/restore, owner/mode, integrity and omission of credential files.
- Actual hosted Compose fixture validates broker/application mount separation;
  expanded version also checks optional UI profile retention and second-pass
  interpolation using a dummy key, never the real Tailscale credential.
- A sustained current-code broker-submit duplicate/restart test is running;
  final machine-readable result is `.lab-state/broker-session-window.json`.
- Superseded CI runs were cancelled to avoid redundant full builds/race tests;
  latest source CI and hosted fixture conclusions must be checked independently.
- Some diagnostic/default-off integration PRs were merged after relevant local
  and hosted checks, while broader Go/race checks were still pending. Do not
  describe those merges as having waited for every hosted check.

## Still not complete

The checkbox defaults OFF. Its presence is not a claim that a long-running
production analysis system has been enabled. Existing encrypted state is restored
before integration; a missing snapshot is never silently treated as a fresh install.

Remaining: lab-specific cross-runner identity/ACL setup and private live transport;
remote Android fixture evidence path and encrypted evidence checkpoints; submitted
sample quarantine/static-analysis pipeline; licensed/contained Windows guest;
dedicated analysis-agent orchestration, live user controls, scheduling/heartbeats,
real loss/revocation/quota tests, self-extension, compatibility and full audit gates.
No arbitrary shell/sample/debug endpoint or unknown-file native fallback was added.
