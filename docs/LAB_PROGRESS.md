# ARTEX lab enhancement — implementation and validation results

Reporting after more than 30 minutes of implementation/validation, at approximately
23:54 IST. The explicit 30-minute endurance run completed successfully.

## Completed in this work window

- Merged PR #13 after its CI passed.
- Opened and pushed the next increment in PR #14:
  https://github.com/sgpt1906-ui/own_artex/pull/14
- Implemented private authenticated fixture RPC with session binding, request
  expiry, idempotent operations, batched actions, event cursors, resumable chunked
  transfer, length/SHA-256 verification and bounded request/storage handling.
- Added broker-owned run correlation, status refresh and cancellation controls.
- Added an agent-facing stdio MCP adapter with only capabilities and harmless
  preflight start/status/cancel tools. No generic GitHub proxy or sample execution.
- Added optional non-root/read-only broker Compose configuration and trusted-host
  credential preparation. PAT and caller credentials have separate ownership and
  mounts. The main deployment does not load the overlay automatically.
- Added control-image publication definition and agent-client files to the future
  app image build; the images are not claimed deployed from the unmerged PR.
- Added real hosted Android/Windows fixtures and Docker separation/restart tests.
- Documented setup in `docs/LAB_SETUP.md`.

## Actual GitHub-hosted results

| Test | Result | Run |
| --- | --- | --- |
| Linux/Android machine requirements, including KVM VM creation | PASS | 47550467143 |
| Windows machine requirements | PASS | 47550468908 |
| Earlier complete three-job foundation proof | PASS | 47551109387 |
| Latest strengthened three-job foundation proof | PASS | 47552630371 |

Latest proof: https://github.com/sgpt1906-ui/own_artex/actions/runs/47552630371

The latest run successfully tested:

1. Real isolated broker, fixture worker and agent-like Docker containers:
   authenticated live fixture RPC, verified file roundtrip, caller/PAT mount
   separation, non-root/read-only settings, no published ports, Compose config
   validation and actual container restart/crash-state reconciliation.
2. Real Android emulator: build/sign the harmless offline APK, install/launch,
   verify adb root availability, perform hash-verified ADB transfer, click a UI
   button, verify changed UI and log state, collect a PNG and reset the installation
   using a same-emulator clean snapshot.
3. Native Windows: compile/run the harmless user-mode C# EXE, observe its file and
   HKCU registry effects, then remove the fixture registry key.

These are known harmless fixtures, NOT proof that unknown-code containment or
cross-runner Tailscale transport is ready. No screenshot/video or sample artifact
was uploaded publicly or to Drive by these tests.

An earlier container assertion incorrectly treated PATH as a PAT variable; fixed
and rerun. Run 47552166514 had an Android fixture failure after adding stronger
checks; the following run passed with phase diagnostics added. Root cause of that
intermittent failure is not established. Reliability investigation remains a gate
before production use; a successful retry is not presented as a proven fix.

## Local validation

- 59 lab tests PASS, including real local stdio MCP → authenticated broker HTTP
  integration, narrow routes, request rejection, private credential preparation,
  replay/expiry, transfer integrity, rollback and owned-run policy tests.
- Four public-workflow security checks PASS.
- Existing Numes configuration test PASS.
- Python compilation, workflow/overlay YAML parsing and Git whitespace checks PASS.

### 30-minute endurance result

- Duration: 1,800.05 seconds.
- Unique dispatch rounds: 3,563.
- Duplicate requests suppressed: 24,941.
- Real GitHub dispatch calls: **zero** (fake dispatcher by design).
- Completed successfully; no duplicate dispatches observed.

This endurance process began against the earlier dispatch-ledger implementation.
It does not establish 30-minute coverage of later MCP/remote-status additions;
current fast tests and hosted fixture tests cover those separately.

## Public-repository audit status

A detect-secrets scan (network verification disabled) screened 1,570 tracked files
at the earlier snapshot and returned 281 candidates, mostly fixtures/placeholders
and dynamic references. This is not an all-clear for every candidate, historical
log/artifact or published image layer. The raw scan baseline stays private/ignored.

## Current blockers and explicitly unfinished work

The GitHub integration returned 403 for creating the separate lab repository,
accessing Actions Secrets, and requested repository security settings. No PAT was
read, created or substituted. Owner actions and follow-up wiring are documented in
LAB_SETUP.md. Never send a PAT through chat.

Still incomplete: separate lab repository provisioning, actual PAT injection in
the main workflow, Tailscale identity/ACL configuration and cross-runner RPC,
Windows isolated-guest media/containment, unknown-file execution, continuous private
Drive evidence persistence, GUI streaming viewer and automatic analysis-agent
registration. No claim of a complete malware-analysis service is made.

At report time PR #14's latest dedicated lab proof is green, as are Python, web,
shell and vulnerability CI checks. The full Go and Go-stable checks are still
running, so PR #14 has NOT been merged. The existing runtime/Funnel sessions and
Drive snapshots were not restarted or modified.

## December 6 build-only implementation window — superseding status note

Earlier PASS/deployment statements are historical and do not validate the current
uncommitted source changes. The latest user instruction prohibited tests, builds,
linters, verification/deployment workflows and push-triggered checks through
12:00 IST. None of those were run for this implementation window; no commit,
push, deployment or activation-gate change was performed.

Current source inventory: `docs/LAB_BUILD_1200.md`. Private-worker authority,
ACL intent and opt-in lifecycle details: `docs/LAB_PRIVATE_WORKER_BOUNDARIES.md`.

New source covers optional separate hosted static workers and fixed parser image
packaging, durable allocations/job credentials/uncertainty, worker-only private
ingress, default-off main-workflow integration, enriched static plans, private
recipes, findings/immutable report inventories and hash-checked downloads,
source-linked agent guidance, restore staging/cursor admission, recipient-aware
incremental dedup and host-service startup/shutdown ownership. Dormant Windows
and isolated APK primitives also gained staging/resource/cleanup source work.

This is not a completed production malware-analysis service. No submitted-file
execution, Windows boot/rights, actual new image build, new autonomous LLM run,
new static-worker dispatch, private ingress reachability, fresh Drive roundtrip
or repaired public Funnel has been demonstrated by these changes. Experimental
paths stay default-off and submitted-file dynamic profiles remain unregistered.
Further testing requires explicit authorization; noon does not itself authorize
a test, push-triggered CI, deployment or containment-gate bypass.


## Testing authorized after the build-only interval

See `docs/LAB_VERIFICATION_1500.md` for actual post-build testing, fixes, hosted run identities, deadline-close soak/mutation totals and the unresolved latest Go race-check rerun. This supersedes source-only disclaimers only for the explicitly demonstrated fixture/boundary paths, not submitted-file execution, guest containment, public Funnel or main-session activation.
