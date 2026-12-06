# Midnight integration window — 6 December 2026

Deadline: 7 December 00:00 IST / 6 December 18:30 UTC.

## Phase discipline

BUILD is active. Do not run tests, smoke checks, fixture workflows, application startup, builds that execute verification, or push changes that start hosted tests until the implementation phase has explicitly ended. Source inspection and editing are permitted. No prior test result counts as verification of changes in this window.

## Delivery sequence

1. Access: bounded private diagnostics distinguishing internal application reachability, node state, admitted forwarding configuration, and independent-peer browser access. Never equate configuration admission with remote reachability. Preserve HTTPS as a deliberate mode and explicit private HTTP as a separate mode.
2. Static path: trace import, quarantine/hash identity, bounded parsers, supplemental tool dispatch, evidence catalog, finding/report generation and restore. Repair missing integration rather than relabeling reservations as completed analyses.
3. Dynamic path: trace allocation, worker identity, ingress scope, sample transfer, actions, screenshots/logs/files, cancellation and reconciliation. Retain honest execution-boundary labels. Do not remove independent identity/access gates to satisfy a deadline.
4. Autonomous path: ensure provider failures, partial tool results and persisted finding/report outcomes are distinct. Do not retry uncertain non-idempotent actions.
5. Persistence and UI: ensure work is discoverable after reconnect/reload and checkpoint restore; expose precise pending/failed/unsupported states.
6. Explicit BUILD COMPLETE checkpoint: list implemented paths and remaining limitations. Only then enter verification. Do not claim unsupported features complete.
7. Verify, fix defects and report exact deployed versus branch-only state. Merge/deployment must not conceal failed checks.

## Known starting facts

- Session 47657733973 ended successfully, including final snapshot/teardown; saved contents have not independently been restored in this window.
- Phone Tailscale ping succeeded while browser HTTPS timed out. Exact cause remains unconfirmed; terminated runner cannot be live-inspected.
- Latest code CI 47660827359 failed pinned-Go race tests. Earlier green revisions are not a substitute. Raw hosted log retrieval has failed in this environment.
- PR 33 is open. Submitted EXE/APK profiles are not registered as available. Real-model persisted-result proof failed.

## Verification boundary

No test has been run for this build window. Updating this document is not build completion or feature verification.

## Build ledger (unverified source changes)

- Session access: bounded private diagnostics on both startup success/failure; coarse categories are check annotations, with no node names, peer addresses, URLs, certificates or raw output. UI startup summary no longer equates internal readiness with browser access.
- CI visibility: race test command will expose validated failing package/test identifiers in check annotations while preserving original failure status. No tests have been run by this change.
- Static queue: direct oldest-eligible selection prevents work older than the newest 100 UI sessions from starving.
- Static completion: new-plan policy is frozen at reservation; hash/sample-bound deterministic indicators and explicit limitations precede the immutable report. Legacy plans retain old policy. Policy rows receive restore validation.
- Partial outcomes: cancelled/failed/lost plans assemble a discoverable limitation report rather than disappearing without an outcome artifact.
- Agent: bounded plan wait covers supplemental tools and report assembly; guidance distinguishes deterministic assessment from model reasoning.
- Browser: immutable plan references survive same-tab reload in account-scoped storage; recovery reuses exact request and verifies acknowledgement identity.
- Android: trusted job supervisor plus journal/evidence bridge connects existing offline namespace pipe runtime to incremental private evidence, fixed operation IDs, cancellation observation, hash verification and final scoped reports. No action replay after restart/ambiguous exchange. Low-level journal can store android-offline sessions; caller/controller execution admission remains disabled. This is not yet remotely allocated or production-integrated.
- New contract tests have been authored only, not executed. Direct Windows transport is now being built; remote submitted-APK allocation and general caller-to-worker activation remain unimplemented. Therefore BUILD COMPLETE has not been declared.

### Windows direct-host source boundary

`windows_host_transport.py` adds an explicit ordinary-user stdio transport using the fixed Windows agent. The default serial/VM transport remains separate. The new mode requires explicit host-risk acceptance and rejects administrator execution; it is not a fallback when VM or serial setup fails. Local channel configuration receives a Windows ACL before writing. The launched agent and sample receive allowlisted environment variables, not inherited CI/provider/Drive variables. The fixed agent now captures bounded stdout/stderr independently of its protocol, exposes process logs, and bounds file capture while files grow. Known launched processes are stopped on orderly agent shutdown, without claiming descendant cleanup.

This is unverified source, not an allocated Windows worker or proof that the GitHub Windows desktop/account provisioning path is complete. Same-account host programs can tamper with control files and evidence. A short-lived host is not a malware sandbox. No profile was enabled and no sample was executed in this build window.

### Current implementation checkpoint

Build-only work remains local to the current branch; no push, CI dispatch, local test, syntax checker, compiler, emulator or application has been run in this window. Test source files were authored but not executed. The implementation phase has not ended.

Next integration work is still concrete: provision the ordinary Windows desktop account on a hosted runner; connect native Windows operations/evidence to scoped remote session authority; add submitted-APK remote allocation/ingress using the existing independently provisioned identities; expose only configured dynamic paths through caller/controller/UI admission; exercise the restored normal workflow after building ends. Existing low-level runtime code and journal support do not imply those paths are available to ARTEX yet.

The stopped session's successful teardown and the previous CI failure remain historical observations. Nothing in this source checkpoint establishes that UI connectivity, provider availability, Windows ordinary-user startup or end-to-end dynamic allocation now works.
