# Integrated analysis build pass — 6 December 2026

Status: experimental, default-off. Build-first implementation; record verification
outcomes below before promotion. This document does not supersede containment,
licensing or hosting-policy gates in ARTEX_LAB_PLAN.md.

## New connected components

- `session_controller.py`: narrow private caller/worker HTTP service. Workspace
  import and streamed uploads feed quarantine; sessions, revisioned lifecycle,
  queued fixture actions, scoped worker claims/completion, cursor events and
  bounded binary evidence retrieval are connected through one private journal.
- `evidence_store.py`: SQLite WAL/FULL session and operation journal plus immutable
  hash-checked blobs, storage pressure, online backups and remote durability cursor.
  Claimed actions survive restart as ambiguous and are never automatically replayed.
- `android_session_worker.py`: real ADB adapter for the repository-owned harmless
  fixture: build/install/launch/observe/UI input/screenshot/filtered log/reset/stop.
  It accepts no arbitrary APK/path/shell/download operation. App data clear is
  labelled as such, not misrepresented as a full guest reset.
- `analysis_mcp.py`, `register_analysis.py`: independent optional MCP integration.
  Existing preflight MCP is untouched. Static start/import, private sessions,
  action status, cancellation, event subscriptions and chunked evidence retrieval.
- `static_daemon.py`: trusted-host static queue consumer. Docker authority stays
  outside ARTEX/controller containers; sandbox receives one read-only payload.
- `evidence_checkpoint.py`: private sample/report/evidence archive, age encryption,
  rclone upload, remote downloaded SHA-256 verification, then durable-cursor advance.
  Only the trusted uploader receives Drive authority. No plaintext/public artifacts.
- `evidence_restore.py`: fresh-directory restoration, regular-path allowlist,
  no extractall, quotas, SQLite/blob/sample verification, worker-key revocation
  and ambiguous-action preservation. No active state overwritten.
- `provision_analysis.py`: independent private caller and expiring worker identities.
  Worker key digests are bound to sessions in the journal. No token output.
- `server/lab_analysis.go`: authenticated fixed-route bridge. It does not forward
  browser cookies/authorization, worker routes, redirects or arbitrary destinations.
  Feature unavailable unless trusted configuration is explicitly supplied.
- `/analysis` UI: upload, static/fixture session creation, lifecycle, fixture
  controls, event replay, durability warning and hash-verified private evidence
  downloads/screenshots. No HTML execution of sample text.
- `docker-compose.analysis.yml` + `Dockerfile.lab-analysis`: opt-in isolated service,
  no published ports, no Docker/PAT/Drive mounts. Not included in production workflow.
- `lab-private-session.yml` + `cross_runner_fixture.py`: explicitly opt-in two-runner
  private Tailscale/Android fixture harness. Identity derivation stays inside trusted
  bootstrap steps; no secrets in workflow inputs/outputs/artifacts. Neither job
  receives ARTEX_LAB_PAT or Drive credentials. Operator must review/configure the
  fixture tag ACL and set LAB_PRIVATE_FIXTURE_ENABLED before dispatch.
- `windows_guest.py`: unprivileged, KVM-only, offline QEMU launch primitive with
  reviewed local media manifest, hash checking, per-session overlay, private UNIX
  control/display sockets and no native/TCG fallback. Not connected to controller;
  no Windows media, guest agent or validated Windows analysis profile is supplied.
- `skills/binary-mobile-analysis`: capability-first agent playbook with evidence,
  ambiguity, durability and untrusted-output rules.

## Provisioning and trust

Do not start the new overlay by default. Build/review/verify it first. Service UID
10002 needs its own private state/controller config. App server UID needs a 0600
caller-token copy; executor UID 10001 needs its own 0600 caller token/client config.
The client config must point to `/run/analysis/caller-token` inside the app. A host
path written by generic provisioning is NOT automatically a valid container path.
No mount of controller config/state or worker keys belongs in ARTEX.

The static daemon is a trusted host operator component with Docker authority,
not an untrusted-agent tool. When using UID-separated container state, arrange an
explicit reviewed host execution UID/group; do not relax private file modes to
make permission errors disappear. Production bootstrap integration is deferred
until combined fixture proof passes.

The private fixture workflow defaults disabled. It uses existing Tailscale OAuth
bootstrap only in trusted workflow/action steps. Its tag must authorize only the
intended fixture peers/control port; it must not broaden the public UI ACL or
publish worker RPC through Funnel. OAuth bootstrap is not delegated to guests.
A future deployment can replace this with scoped workload identity after claims
are configured and verified. This fixture workflow does not configure tailnet ACLs.

## Important limits

- No submitted-file dynamic execution, unrestricted malware egress or native
  Windows fallback is enabled.
- No Windows rights are inferred from an attestation string; the owner must
  actually establish appropriate rights. The launcher is not a legal review.
- Full guest reset, Windows control agent/tooling, live video/debugger sessions,
  richer decompilation, reusable tool registry and autonomous LLM orchestration
  remain separate work.
- A successful local integration test is not a successful cross-runner test.
- A successful encrypted local restore is not a verified Drive roundtrip.
- Existing main Drive snapshots do not automatically include this new store.
  The separate uploader must be explicitly scheduled and restore coordinated.
- Funnel TLS failure is not fixed merely by adding a new private controller.
- Container/VM flags are not proof of containment. Resource, boundary and failure
  tests must pass before enabling a relevant execution profile.

## Verification results

Pending combined verification after build pass. No results are implied by the
presence of test files or the manual workflow.
