# Final build-only integration window — historical source status

For subsequent work, accepted private access modes and newer measured results, see `LAB_STATUS_2009.md`. The statements below describe the earlier 18:00 window; they are not the current deployment status.

Requested no-earlier-than stopping point: 18:00 IST / 12:30 UTC, observed Dec 6 clock. No new tests, linters, compilation checks, verification workflows, publication or deployment are being run while this window's implementation remains incomplete. Changes are deliberately not pushed during the build-only interval because push triggers CI. The preceding verification report does not validate these new drafts.

## New source integration

- Read-only capability explanation embedded in existing authenticated capabilities response, with a UI panel distinguishing configuration, fresh host leases, unavailable dynamic profiles and externally observed public TLS. Caller/worker assertions cannot clear fixed blockers.
- Stable newest-first keyset session discovery beyond the first 100 sessions, with task/sample/profile filters, direct UUID recovery, MCP access and a browser recovery panel. The old list endpoint is retained for compatibility.
- Retry-stable session reservation keyed by an immutable request UUID, deriving the session identity and reserving both in one SQLite transaction. Browser pending references are saved before network ingress, with explicit same-request reconciliation after reload or an uncertain acknowledgement. No new dynamic profile is enabled.
- Selected historical-session metadata is recovered separately from the newest-session list so agent launch does not accidentally use current form values for an older selected session.
- Trusted-host-only per-session encrypted export source: selected indexed evidence, bounded events/findings/reports and a manifest. No raw database, submitted payload, worker key, host policy, PAT or Drive configuration is exported. It is not registered as an agent tool and does not publish to a remote.

## Non-negotiable unresolved boundaries

Source work cannot supply a Windows license/media, prove ordinary-user desktop operation and guest containment, repair an external public certificate service, or make an unobserved ACL/worker allocation proof true. These remain disabled/unverified, not replaced by host execution, a private-only UI or a TLS bypass. This document is not a claim that the entire project is complete.

## Verification status

All changes above are unverified until the user-authorized testing phase. Existing test/build results belong to their recorded prior revisions only. No secret read-back, account-policy change or production activation is part of this source-only interval.

### Additional source work

- Non-idempotent conversation/LLM launch references now survive same-tab reloads, with explicit `conversation_pending`, `turn_pending` and `accepted` states. No automatic replay or time-based forgetting. Deliberately preparing another conversation requires a warning/confirmation and does not cancel the old run.
- Browser recovery keys are display-account scoped (not an authorization boundary) and contain no credentials, objectives or sample bytes. Storage failures stop new requests before ingress instead of silently changing IDs.
- Session export source now uses a SQLite read transaction, pre-admits structured metadata byte budgets, verifies each copied immutable blob and atomically publishes a completed ciphertext through a same-filesystem exclusive hard link. Raw evidence can itself contain private/sensitive text; encryption is not a secret classifier.

### Dormant Android namespace proof candidate

Added an owner-only manual workflow source, pinned to an explicit reviewed SHA and repository-owned fixture confirmation. It provisions a dedicated no-Google SDK and KVM, then exercises the dormant isolated runtime through pipes with only the repository fixture APK. No push/PR trigger, submitted APK input, secrets, OAuth, public artifacts, publication or activation changes. The source has **not been dispatched or validated** in this build-only window. SDK terms/media and source need owner review before dispatch; success would be a fixture observation, not independent submitted-file containment approval.

### Recovery/export details

Session catalog source includes indexes for its keyset order and task/sample filters. Exact browser reservation bodies are validated before storage or ingress, and manually forgetting a malformed reference requires an explicit duplicate-work warning. Per-session export source also includes bounded operation records so finding operation citations can be inspected without copying the full credential-bearing controller database.

### Complete indexed-evidence discovery source

Added a paged per-session artifact catalog and MCP/browser integration for every indexed screenshot, log, UI tree, report, file and manifest, including evidence outside the UI's rolling recent-event window. The browser verifies per-chunk session/blob metadata and a final SHA-256 before a user-requested opaque binary download, aborts stale session/filter requests, caps downloads at 32 MiB and bounds displayed catalog rows. Nothing is automatically executed, extracted or rendered as HTML. This new code remains unverified during the build-only window.

### Verification boundary at close

The current source-building pass is finished for the new supported-scope integrations described here. This does **not** finish the broader submitted-file dynamic-analysis project or satisfy external prerequisites. A post-18:00 check may validate these specific source changes; it must not be described as proving the disabled guest/execution/ingress paths. New fixture tests were written, but not executed before the deadline. Reservation-journal restore source also checks deterministic request/session/body relationships before installation.

## Post-deadline local verification — 6 December 2026

The deadline marker recorded **12:30:00 UTC / 18:00 IST**, and only afterward were checks started.

- Python harmless boundary suite: **232 tests passed**, including nine new reservation, pagination, artifact scope, restore relationship, readiness and private-export-selection fixture contracts.
- TypeScript `tsc --noEmit`: passed.
- Browser PNG admission suite: **3 tests passed**.
- Production static frontend export: passed, **34 pages generated**. This is a build result, not deployment/authentication proof; Next warns that static export does not provide API routes/middleware.
- `git diff --check`: passed.

The export fixture mocks the age command to inspect selection and atomic publication; it does **not** prove actual encryption. No new Android namespace workflow, submitted sample, licensed Windows VM, public Funnel, remote allocator or real LLM run was exercised. Go is unavailable in this local sandbox; no new local Go test result is claimed. Earlier verified hosted tests apply only to their documented historical revisions. The owner-only namespace workflow remains dormant/unverified and requires review before dispatch. The full requested project is still not complete.
