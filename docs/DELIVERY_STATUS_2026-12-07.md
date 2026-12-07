# Delivery status — December 7, 2026

Status recorded at 14:21 UTC / 19:51 IST; session capacity observation is still
running. This is a source/evidence ledger, not an assertion that the entire goal
has been runtime-validated.

## Requested order and actual outcome

| Phase | Work | Evidence / boundary |
|---|---|---|
| 1. Session startup/access | Earlier independent authenticated browser/allocator access passed; later session storage failure diagnosed; capacity guard and restore/retention fixes added | Access controller `47828122064`, peer `47828221047`; controller subsequently ended with failed uploads. Storage diagnostic `47834783227` succeeded at its narrow scope. Stateful restart remains blocked by account capacity. |
| 2. All upstream updates | Imported full baseline delta through `4dc6f33f1bc65f0d06e42e6d69424da5fb8f94ca` and joined upstream ancestry | Content commit `888fb8f4`, ancestry commit `5fa0dbe0`. Direct refetch at 14:20 UTC found no additional upstream commits missing from this branch. No integration tests/build/deployment. |
| 3. Better ARTEX | Capability-aware planning, discovery, authorized task-local acquisition, persisted handoff, evidence/provenance links and UI implemented in source | Reuses upstream task/intent/worker/finding/report systems. New source is untested/undeployed; not proof of universal tool availability or expert-level autonomous completion. |

## Session blocker, precisely

The diagnostic reported 281,152,385 free Drive bytes, below the 322,497,003-byte
main snapshot. A tiny non-secret upload and exact-probe cleanup succeeded;
authentication alone is therefore not the issue. About 8 GB was reported in
trash. Old trashed ARTEX snapshot metadata was found within the application's
snapshot folder. No permanent deletion or whole-trash cleanup was performed.

Drive's latest pointer still names `20261207T132940Z-47828122064`, a periodic
checkpoint from about 19:00 IST. Its archive exists with matching listed size.
This is not a new ciphertext digest verification, decryption or full restore.
Later runtime state is not confirmed saved, and the old session URL is not live.

Source fixes:

- Fail stateful startup unless two estimated main snapshots plus 64 MiB fit.
- Before upload, require one actual encrypted snapshot plus 64 MiB, so an upload
  can consume its previously reserved headroom.
- Keep a private encrypted local recovery copy before upload; no automatic
  alternate cloud/artifact upload. Hosted runner disposal still loses local data.
- Restore normal task-local npm relative links without allowing cross-task/root
  escapes, link pivots or archive special files; copy new venv interpreters.
- Keep normal trash retention by default. Optional explicit owner permanent
  retention targets only expired, strictly named main snapshots, protects the
  active published snapshot and never empties existing Drive trash.

Required owner action: free sufficient storage or approve a specifically scoped
irreversible cleanup. Adding account capacity or provisioning an approved remote
is an alternative. No deletion authorization is inferred from the request to fix
sessions. Analysis evidence and future growth need capacity beyond the main
snapshot estimate.

## Broader source delivered

- Canonical 19-entry discovery catalog, not an installed-tool allowlist.
- Authenticated safe-column configured inventory and Auto read-only discovery
  tools; five-second query context and bounded tool/skill/MCP responses.
- Task-local Python/npm/Go/release acquisition, exact versions, digest-pinned
  release assets, constrained redirects and bounded archive selection.
- Durable plan/operation IDs with no automatic replay after ambiguous outcomes;
  installed-not-executed receipts with observed platform, executable hashes,
  resolution-report/lock references and safe failure reasons.
- Explicit acquisition/network/build/lifecycle opt-ins and shared 30–600 second
  installation budget; enclosing task cancellation/deadlines remain authoritative.
- Credential stripping with narrowly preserved recording-proxy marker, public
  CA trust and numeric task cancellation attribution. No root installer RPC.
- Planner/Auto/task-steering handoff guidance plus optional persisted
  `execution_requirements` on intents and a read-only graph detail renderer.
- Capabilities workbench; owner bindings and disabled services remain visible
  rather than silently enabled by discovery.
- Missing bundled skills imported after encrypted restore without overwriting
  existing owner-edited skill directories or implicitly changing bindings.
- Four stable Numes secret slots and optional explicit role bindings; default
  primary-first failover is not four-way worker balancing or four independent
  quotas. Provider model/limits remain unverified.

## Source review issues addressed after the earlier stop

1. Found actual Drive capacity blocker rather than assuming tailnet or key error.
2. Corrected earlier documentation understating the imported upstream target.
3. Preserved recording proxy/public CA compatibility without forwarding private
   proxy credentials or disabling TLS verification.
4. Prevented restored skill mounts from hiding entirely new bundled skills.
5. Made execution/evidence prerequisites survive intent resume rather than prose
   context alone, while keeping them advisory rather than granting privileges.
6. Bounded inventory SQL, receipt enumeration, acquisition time and release
   archive headers/directories; retained provenance and failure context.
7. Preserved the non-secret task cancellation marker across installer spawning.
8. Reconciled package symlinks with snapshot restore protection and made quota
   reclaiming retention an explicit, narrow owner decision.

## Validation record

**Only session repairs were tested:** the earlier access proof, the hosted storage
diagnostic, and 23 passing local mocked/synthetic session persistence cases.
One intermediate synthetic restore run failed because the sandbox's older Python
lacks `TarFile.extractall(filter=...)`; compatibility handling was added before
the suite passed. Synthetic archive payloads were inert text, not acquired tools.
No remote permanent deletion was exercised.

No tests, lint/syntax checks, builds, scans, payload runs or deployments were run
for upstream integration, acquisition, inventory, intent handoff, UI, Numes or
broader autonomous behavior. Commits carry `[skip ci]`; no claim of application
readiness follows from clean Git status, successful push or session-only tests.

PR #33 is open and has not been merged. Work is on
`arena/e83b5908-own-artex`; no other branch was created, switched to or pushed.

See also: [Operating model](BETTER_ARTEX_OPERATING_MODEL.md),
[capability architecture](ARTEX_CAPABILITY_ARCHITECTURE.md),
[upstream integration](UPSTREAM_INTEGRATION.md), and
[session setup and persistence](OWN_ARTEX_SETUP.md).

## Final capacity observation — 14:29:55 UTC / 19:59:55 IST

Read-only diagnostic run **47836889587** completed successfully; the application
job was **skipped**. Success means the diagnostic ran, not that persistence was
repaired. Across **15 observations**, final available capacity remained
**281,152,307 bytes**, below the **805,306,368-byte advisory**; the known latest
snapshot is **322,497,003 bytes** before required headroom. Reported trash was
**8,028,675,182 bytes**. The tiny upload/observation/cleanup probe succeeded;
large-snapshot upload and snapshot restore remain **unverified**. No application
was started and no existing trash was permanently deleted.

The remaining owner action is to free sufficient Drive capacity or explicitly
authorize scoped permanent cleanup of obsolete ARTEX backups, then re-run the
session-only persistence/startup checks. Default-off future retention does not
clear existing trash. Phase-two/three runtime validation remains deliberately
unperformed, not silently waived or reported as complete.
