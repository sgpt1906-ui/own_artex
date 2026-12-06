# Lab continuation: 01:00–01:40 IST validation window

## Shipped and verified

PR #17 (broker/MCP hardening and real integration) and PR #18 (fault endurance,
workflow regression tests and setup correction) are merged. No live ARTEX session
was restarted and no existing Drive archive or Funnel configuration was changed.

### Real saved-credential integration

https://github.com/sgpt1906-ui/own_artex/actions/runs/47561256942 — SUCCESS.

This is the actual broker in a hardened non-root/read-only container, a separate
internal-network-only caller container, and stdio MCP. The PAT is a broker-only
read-only mount, not an agent environment variable, MCP configuration, artifact or
client mount. The trusted bootstrap removes the environment copy before starting
Docker children. This is credential separation from the caller, not a guarantee
against the trusted host administrator or kernel compromise.

The test verifies MCP discovery/capabilities, rejection of an unsupported shell
tool, both fixed preflight dispatches, duplicate suppression, owned run correlation,
successful completion and completed-run cancellation as a no-op. The two child runs:

- Android: https://github.com/sgpt1906-ui/Artex-Lab/actions/runs/47561324581
- Windows: https://github.com/sgpt1906-ui/Artex-Lab/actions/runs/47561326224

Both succeeded. No sample was ingressed or executed.

### Hosted foundation and repository checks

- Latest foundation: https://github.com/sgpt1906-ui/own_artex/actions/runs/47561441680
  — Docker isolation/restart, Android fixture and Windows fixture all SUCCESS.
- Full PR CI: https://github.com/sgpt1906-ui/own_artex/actions/runs/47561446674
  — SUCCESS, including Go/race/stable-toolchain tests. Web was correctly skipped
  by the path filter here; the prior code revision's web check passed.
- Image build/push: https://github.com/sgpt1906-ui/own_artex/actions/runs/47561254541
  — app, runner, worker, egress-proxy and lab-control all SUCCESS. Publication is
  not evidence of public package visibility, digest/CVE clearance or live rollout.
- Final local regression: 74 lab tests; 6 workflow-security tests; snapshot manager
  clean restore/corruption/fresh-state/retention/stop-signal integration; Numes
  profile validation — all PASS.

### Defects addressed and uncertainty retained

- Broker correlation now also requires the expected workflow path and owner actor.
- Broker rejects duplicate Content-Length, duplicate JSON keys, nonfinite values,
  truncated bodies and over-deep JSON; fixed error responses avoid raw exceptions.
- Android emulator console save/load must explicitly acknowledge OK, not merely
  exit zero. Restore now waits for Android/package-service readiness and emits
  more precise fixed phase names on failure. Mutating snapshot load is not retried
  after an ambiguous timeout.
- Earlier Android run 47559748924 timed out at snapshot reset. Two subsequent
  hosted foundations succeeded; this is not proof that intermittent timeouts have
  been eliminated or that their precise root cause was determined.

### Sustained RPC fault validation

A real 1080.05-second offline run on the current fixture implementation completed:

- 2,050 round trips and restart recoveries.
- 203,319,740 bytes transferred and compared byte-for-byte.
- 14,350 concurrent duplicate requests suppressed.
- 8,200 deliberate conflicts/rollback/session/expiry faults rejected.
- Zero real GitHub requests; no credentials or samples used.

The ignored machine-readable report is `.lab-state/rpc-fault-endurance.json`.
The separate broker-submit endurance run also completed: **2340.29 seconds**,
**4,637 unique fake dispatches**, **32,459 duplicates suppressed**, zero real
GitHub requests. Its report is `.lab-state/endurance-current.json`. It began
before the HTTP/correlation hardening above and covers duplicate-submit
durability, not those later changes.

A further 24 consecutive complete local lab-suite runs passed: **1,776 test
executions**, zero failures, 142.32 seconds. Final workspace clock verification:
**01:40:06 IST, 6 December 2026**; work continued through the requested cutoff.

### Secret scanning scope

An offline detect-secrets 1.5.0 scan of lab code, the three credential workflows and
control Dockerfile found two candidates. Both were inspected: a literal dummy
Docker-test password and the test-only URL `http://user:password@host`. No credential
verification network calls were used. This narrow result is not a clearance of
all repository history, runtime secrets, dependencies or the earlier 281-candidate
whole-repository baseline.

## Still incomplete — not silently enabled

- ARTEX live-session broker overlay/MCP registration and persistent ledger recovery.
- Lab-specific private cross-runner networking and live evidence transport.
- Encrypted Drive evidence integration with the main workflow.
- A contained Windows guest with a legitimate image/licensing and verified GUI.
- Unknown-file containment, sample ingress and full EXE/APK analysis orchestration.
- Complete publication/dependency/CVE/security-settings review.

The MCP integration above is a separately validated caller container, not the
running ARTEX application's actual MCP registration. The optional overlay remains
off. Existing personal-tailnet credentials were not copied into guests. No arbitrary
shell/debugger/sample endpoint was added. Future sample jobs must check their
actual requirements before ingress, and must never fall back to running unknown
files directly on the Windows runner or trusted controller.
