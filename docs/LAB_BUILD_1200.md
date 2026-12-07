# Build-only work window: December 6, through 12:00 IST

## Standing instruction for this window

The user explicitly prohibited testing and requested implementation only. No test
suite, compiler/build command, linter, syntax checker, verification workflow,
container/emulator execution, cloud roundtrip, deployment or end-to-end probe is
authorized by this document. Existing earlier green results do not establish the
correctness of any changes in this window. Source inspection/editing is not a
claim that the resulting implementation runs.

Pushes are held during implementation to avoid triggering the repository's
push-driven verification workflows. New remote activation gates are not set.
No secrets were retrieved or printed, no repository visibility changed and no
existing main Drive snapshots were modified by this work.

## Implementation inventory (all new work is UNVERIFIED)

### 1. Trusted automatic harmless-worker allocation

- `scripts/lab/analysis_scheduler.py`: private-host allocator with a fixed
  repository/workflow/ref policy, exact expected source SHA, durable reservations,
  session-bound derived worker identities, expiry, run correlation and revocation.
- Dispatch states are reserved before the network request. An uncertain dispatch
  is reconciled, never automatically dispatched again. Multiple remote matches
  require explicit operator reconciliation. Cancellation also records ambiguity
  rather than repeatedly sending non-idempotent network requests.
- `.github/workflows/lab-allocated-android.yml`: dispatch-only GitHub-hosted worker,
  gated by an owner-enabled repository variable, owner actor, harmless-fixture
  confirmation and expected source SHA. No submitted sample input, PAT/Drive
  authority, public artifact or fallback to a broad default tailnet tag.
- `prepare_allocated_worker.py`: a separately scoped Actions step converts an
  independent derivation secret into only the reserved session's credential.
  Worker configuration never contains the derivation master.
- This does not configure tailnet ACLs, a private controller route, repository
  variables or matching Actions secrets. Those are deployment prerequisites.

### 2. Durable, resumable analysis plans

- `analysis_plans.py`: idempotent plan reservations with deterministic session and
  macro identities, revisioned cancellation and evidence-linked state changes.
- Static plans cannot escalate into dynamic execution. Harmless Android plans
  accept no submitted APK. Blocked/ambiguous/lost work is not replayed.
- A separately opted-in controller supervisor advances plans. A disabled engine
  leaves reservations queued; a missing worker remains a real waiting state.
- Available-profile completion assembles a private scoped report, not a malware
  verdict or a claim of complete analysis.

### 3. Private versioned extension registry

- `extension_registry.py`: immutable recipe/skill versions, expected-revision
  updates, content hashes, exact-version invocation and journal provenance.
- Recipes compose fixed `fixture.*` actions or reviewed `static.*` tool requests.
  They cannot introduce a shell, executable source code, arbitrary hosts, paths,
  images, credentials or execution profiles.
- Static recipe composition uses stable per-step job identities and is resumable,
  not a transactional all-or-nothing macro. Android fixture macros remain atomic
  queue reservations.
- `extension_admin.py`: trusted local owner disable/enable with expected head
  revision. Agent/API calls cannot reactivate an owner-disabled extension.
- Markdown skills remain untrusted text; this is not general executable-plugin
  self-extension. Registry data is stored inside encrypted journal checkpoints.

### 4. Evidence-linked findings and reports

- `analysis_findings.py`: immutable finding identities, source validation against
  the same private session, observed/inferred/unverified labels and report blobs.
- Observed assertions require linked blobs or successful operations. This is
  source linkage, not automatic semantic validation of an author's assertion.
- Reports include operation states, evidence hashes, truncation indicators and
  the durability cursor at assembly. They explicitly withhold a malware verdict
  and full-analysis-complete claim.
- New caller routes and MCP tools cover plans, private extensions, findings,
  reports, sample inventory and supplemental static jobs. Worker/admin routes are
  not forwarded by the authenticated browser bridge.

### 5. Main-session persistence plumbing

- `evidence_catalog.py`: encrypted latest-bundle locator with opaque IDs and
  ciphertext hashes. Bundle and locator remote verification precede local cursor
  acknowledgement. No public plaintext index.
- `analysis_persistence.py`: dedicated `analysis-evidence-v1` remote child,
  fail-closed first-install/restore, bounded downloads and fresh-state restore.
  Corrupt or inaccessible evidence never silently becomes a fresh installation.
- `prepare_analysis_overlay.py`: distinct UID-owned credentials, read-only
  authorized import inbox, internal-only controller network, and no PAT/Drive
  mounts in ARTEX/controller containers. Trusted host uploader config stays outside
  container mounts.
- `run-artex.yml`: default-off analysis input plus an exact reviewed-SHA variable
  and matching application-image revision gate; restore before activation,
  periodic analysis saves, final-save status propagation and clean shutdown.
- This is source-only wiring. No reviewed-SHA gate was set and no workflow ran.
  The current source has not been used to build a deployable application image.
- The periodic full-bundle publisher still uses full snapshots; it is separate
  from the additional incremental format below. Do not mix writers/cursors.

### 6. Incremental encrypted object persistence

- `evidence_incremental.py`: opt-in separate `incremental-v1` format. Immutable
  payloads, reports and blobs have independently encrypted, opaque remote objects;
  encrypted indexes reference their sizes and hashes.
- Each unique plaintext object is uploaded once per remote namespace. Previously
  uploaded ciphertext is downloaded for SHA verification before a newer cursor is
  acknowledged. This reduces repeated remote writes/storage, not verification
  download bandwidth.
- A frozen journal index plus encrypted locator supplies restore discovery.
  Restore authenticates/decrypts objects, applies bounded known paths and reuses
  the existing fresh-state restore primitive. No remote deletion or garbage
  collection is performed.
- Disk/object/index budgets fail closed. This format is not enabled in the live
  workflow and has not been exercised locally or against Drive.

### 7. Richer bounded static analysis

- `static_formats.py`: PE sections/imports/exports and sampled entropy, declared
  mitigations, ELF headers, bounded binary Android manifest permissions/components,
  DEX metadata/classes, and literal URL/domain candidates. No network queries or
  execution. APK metadata is decompressed in memory with explicit budgets; no
  archive member is written to an attacker-selected path.
- `static_worker.py` and `Dockerfile.lab-static` include the new parsers. The new
  worker version is explicitly marked unverified. Parser success is not a trust
  signature or malware verdict.
- `Dockerfile.lab-toolbox`, candidate exact Python dependencies, fixed toolbox
  worker, durable `static_tool_jobs.py`, and a trusted host-only toolbox daemon
  add optional pefile/LIEF/YARA/Capstone requests. Caller code cannot select Docker
  images, host commands or extra CLI arguments.
- Repository YARA rules are structural/literal indicators only. Dependencies have
  not been installed, built or license/supply-chain reviewed in this window.
  No whole-program decompiler or automatic arbitrary-package installer is claimed.

### 8. Dormant ordinary-user Windows guest stack

- `windows_guest_seed.py`: private read-only guest-only ISO with a per-session
  token and source hash; no PAT, Drive or controller credential.
- `windows_guest_setup.ps1`: ordinary-user startup preparation for a pristine
  reviewed image, with no admin elevation, autologon/password change, machine-wide
  script-policy change or network listener.
- `windows_guest_agent.ps1`: offline COM1 fixed-method protocol; bounded sample
  staging/hash/launch, launched-process identity tracking, screen/UI observations,
  literal input, filtered workspace file collection and private evidence chunks.
  Pending side effects are journaled before execution; uncertain outcomes are not
  blindly replayed under the same identity.
- `windows_guest_transport.py`: private UNIX-to-COM1 host adapter, exact protocol/
  source-version negotiation and bounded evidence transfer. Version negotiation
  is NOT remote attestation or containment proof.
- `windows_guest.py`: optional read-only bootstrap ISO and private serial socket,
  environment scrubbing, host disk/log reserves and process-group shutdown.
  QMP remains allowlisted and private.
- No Windows media/rights, prepared guest image, working unattended login,
  successful Windows boot or containment result is supplied. This stack is not
  registered as a controller execution profile.

### 9. Dormant offline submitted-APK runtime

- `android_isolated_runtime.py`: bubblewrap filesystem/network namespace around
  a clean no-Google emulator, only loopback networking, SDK/code read-only,
  private work storage, KVM-only launch and no host credential/socket mounts.
- A fixed reviewed policy selects one package/payload hash/system image. The
  engine stages that APK and supports fixed launch/observation/screenshot/log/
  literal-input actions. There is no host shell or unisolated fallback.
- A private local operation journal preserves uncertain side effects. Pipe frames
  and evidence chunks are bounded. `android_isolated_client.py` supplies a trusted
  host adapter with no reconnect/replay and process-group cleanup.
- Namespace/loopback/KVM/emulator/SDK behavior is UNVERIFIED. It is not connected
  to the controller, allocator workflow or MCP execution profiles. Submitted APK
  execution therefore remains disabled in the advertised live integration.

### 10. Live interface and autonomous-agent entry point

- `analysis-workbench.tsx`: private plan reservations/status/cancellation, sample
  inventory and immutable static/fixture recipe/skill version controls.
- `analysis-agent-launch.tsx`: starts the installed dedicated agent through the
  existing authenticated conversation API and configured LLM. It does not create
  provider keys, claim agent installation or automatically retry uncertain LLM
  launches. Tool/evidence text can reach the configured LLM provider.
- `live-evidence-screen.tsx`: follows the latest screenshot evidence with bounded
  hash-checked browser transfer and private blob URLs, not an image optimizer.
  Evidence-driven frames are not video or proof of current guest liveness.
- Existing event replay catches up through bounded cursor pages. Action/macro
  retries preserve identities rather than inventing a second side effect.
- The UI, TypeScript, Go route additions and MCP discovery have not been compiled,
  linted or exercised in this window.

### 11. Coarse trusted-service health

- `trusted_services.py`: expiring local leases for allocator/base-static/toolbox
  host processes. No credentials or private node names are exposed.
- Capability output distinguishes a live host allocator from an actually ready
  guest. Restoring a checkpoint disables stale service leases and blocks restored
  in-flight worker allocations/actions rather than resuming them silently.

### 12. Public Funnel certificate candidate

- `scripts/funnel_certificate.py` plus a default-off workflow input provide a
  one-request certificate warm-up before public exposure. Temporary certificate
  output stays private and is removed; no cert retry storm or silent Serve fallback.
- This is only a repair candidate for lazy issuance/race behavior. It does not
  establish that the earlier certificate-service server error has been repaired.
  Tailnet/provider configuration or service intervention may still be necessary.

### 13. Separate GitHub-hosted supplemental static worker

- `static_scheduler.py`, `tool_worker_protocol.py`,
  `prepare_allocated_tool_worker.py`, `remote_static_worker.py`, and the
  dispatch-only `lab-allocated-static.yml` add an optional remote queue consumer.
- Authority is scoped to one tool job and its one immutable sample. The worker
  can describe/read/heartbeat/complete/fail that job only; it cannot import other
  files, control sessions, access the caller API, dispatch jobs or access Drive.
- The host bootstraps a job token from an independent static master. The parser
  container never receives that token, master, PAT, registry token or Drive key.
- Actual runner requirements precede payload ingress. Chunk offsets/length/hash,
  final payload identity, fixed tool, scope and reserved immutable image are
  checked in the source path. This has not demonstrated a working boundary.
- Queue reservations, dispatch uncertainty, owner/workflow/source/run correlation,
  once-only cancellation and worker-key expiry are durable. No uncertain dispatch
  is automatically repeated. Missing/duplicate old runs require reconciliation.
- `allocation_runs.py` shares one bounded read-only run-list response per
  allocator tick rather than making the same API query once per queued worker.
  Missing matches advance the polling cursor fairly, not into a new dispatch.
- Local versus remote claims are recorded separately. Restarting a local
  supplemental consumer does not mark a still-running remote claim ambiguous.
  Claimed worker location is explicitly **not attested**.

### 14. Worker-only ingress and opt-in main lifecycle

- `worker_gateway.py`: credential-free fixed-upstream gateway with canonical
  worker paths, mode-specific route allowlists, framing/body/response bounds,
  no redirects and no caller/admin/sample-upload route.
- The optional overlay adds only internal networks and a gateway container;
  no controller host port or public HTTP worker route is published.
- `configure_worker_ingress.sh`: private TCP Serve candidate gated by exact
  reviewed ingress SHA and a separate ACL-review assertion. Public Funnel/UI
  settings are not a fallback. Its actual Tailscale behavior is unverified.
- Main input `analysis_worker_mode` defaults to `none`. Optional `fixture`,
  `static`, or `both` additionally requires the existing reviewed analysis gate,
  independent worker bootstrap configuration and child-workflow enablement.
  `analysis_static_plan_tools` separately defaults to false.
- `prepare_analysis_allocators.py` writes private host policies/PAT/masters only.
  `start_host_service.py` launches fixed root-owned copied source as UID 10002,
  with clean environment/no inherited supplementary groups. Only the static base
  consumer receives the Docker group. No allocator authority is container-mounted.
- Fixture and static workers now use independent OAuth clients/tags and masters.
  Narrow ACL intent and the authority matrix are in
  `docs/LAB_PRIVATE_WORKER_BOUNDARIES.md`; no live policy/secret was changed.
- `stop_host_service.py` pins Linux process identities with pidfds before scoped
  signalling. `quiesce_analysis.py` commits worker revocation separately from
  capacity-sensitive journal events, records uncertain/cancelled work and issues
  once-only cancellation for already-correlated remote run IDs.
- Forced/failed stop, unknown remote IDs or uncertain cancellation make teardown
  non-successful and preserve private local state until runner disposal. Neither
  accepted cancellation nor a saved snapshot attests remote cleanup/secure erase.
- Uploader credentials/HOME now live in a private UID-10002 writable subdirectory
  so rclone can atomically refresh its own configuration without making the
  root-owned runtime parent or container credentials writable.

### 15. Optional enriched static plans and recoverable reports

- `plan_static_tools.py` captures its policy at plan reservation. Existing plans
  are not silently upgraded. It selects only fixed supplemental parsers from the
  already stored, hash-linked bounded base report: YARA for all files, PE/LIEF
  for PE candidates, entrypoint disassembly only for declared x86/x64 PE, and
  LIEF for ELF. No filename-driven command or dynamic escalation is introduced.
- Deterministic per-plan tool IDs survive retries. Missing consumers leave
  `waiting_tools`; ambiguity blocks; failed/cancelled parsers remain limitations
  in the final scoped report. Blocked plans can still be cancelled.
- Reports now capture supplemental jobs, static policy/source selection, the
  session event sequence, truncation and durability. They do not include their
  own not-yet-created artifact in their evidence inventory.
- `analysis_reports` / authenticated `reports` route and UI pagination recover
  immutable report IDs after interruption/reload. Findings/tool jobs/report
  snapshots all have explicit next-page controls rather than silent first-page
  completeness claims.
- The UI can download private JSON snapshots with bounded chunk/identity/length
  and final SHA-256 checks. It guards stale responses across session selection.
  Browser findings/request bodies are not silently persisted across reloads;
  inspect server-side inventories before creating new work after a reload.
- New-agent prompt and skill cover tool/job uncertainty, source-linked findings,
  immutable report retries, private recipes, durability and incomplete scope.
  Existing owner prompts/visibility are deliberately not overwritten.

### 16. Restore and incremental durability hardening

- Full and incremental restore pass the expected encrypted-locator sequence into
  the common staging restore. Manifest, frozen database and locator cursors must
  match **before** the destination state is installed.
- Per-member manifest/database/sample/blob budgets and referenced-sample checks
  complement the existing known-path/hash/object admission.
- Full and incremental uploaders take separate local single-writer locks.
  Incremental dedup namespaces also include the recipient, avoiding silent reuse
  of ciphertext encrypted to an earlier key after recipient rotation. The frozen
  cache database is bounded again after cache insertion.
- These locks do not coordinate independent runners writing the same remote.
  The main session's existing single-writer workflow lock remains important.
  Incremental format remains standalone; no automatic format migration, remote
  deletion, garbage collection or cross-runner compare-and-swap is claimed.
  Age ciphertext integrity is not writer identity or an externally anchored
  anti-rollback guarantee; protect the private remote/account accordingly.

### 17. Additional parser, preview and dormant guest source work

- Bounded static strings now include quota-separated ASCII and printable
  UTF-16LE candidates with explicit selection/truncation scope.
- Android binary manifest parsing checks framework attribute namespaces,
  duplicate attributes, element nesting/context and string-pool boundaries;
  custom namespaces are not interpreted as Android security settings.
- APK inspection prioritizes the manifest, reports duplicate target entries and
  restricts decompression to stored/deflated entries. DEX declared tables and PE
  import/export boundaries gained additional admission checks. All unexecuted.
- Live PNG preview checks its initial IHDR dimensions/pixel budget and evidence
  identity before browser display. SHA integrity is not a safe-image guarantee;
  event-record time is not represented as a proven guest capture timestamp.
- Dormant Windows staging keeps one source descriptor across hashing/streaming,
  checks changes before commit and preserves distinct operation identities.
  Guest journal writes flush and use replacement rather than delete/overwrite.
- Dormant Android now requires an explicit reviewed Java home, rather than
  depending on an absent `/etc/alternatives` link inside the empty namespace.
  It has an idle/boot disk/log/emulator watchdog, signal-driven cleanup and
  stricter UUID/JSON frames; a broken pipe exchange closes the engine instead
  of leaving an unobserved submitted app running. None of this is boundary proof.

### 18. Dormant tooling image publication path

- `lab-publish-toolbox.yml` is manual-only, owner-only and gated by exact reviewed
  source/base variables plus explicit build confirmation. It builds/publishes
  parser tooling only; no sample, tests, dispatch or gate changes are included.
- This workflow has **not** been run. It is not authorization to build during the
  no-testing window. Dependency versions/wheels/licenses remain unreviewed.
- The candidate publisher requires a digest-pinned Python base. Static workers
  can pull their independently approved digest with short-lived read-only
  repository package authority, removed before sample ingress and never mounted
  into the parser. The controller PAT is never used as registry authority.
- `.dockerignore` now also excludes runtime caches/journals/private analysis
  material from build contexts; existing workspace files were not deleted.

## Explicit remaining gates

- User permission for future verification; this window provides none.
- Source correctness, integration, dependency availability, schema compatibility,
  namespace/VM boundaries, negative-network cases, cleanup and restore behavior.
- Narrow tailnet controller/worker ACLs, reachable private controller route,
  matching independent derivation secret and selected-repo dispatch authority.
- Reviewed deployable image and exact-SHA activation gate. No production promotion
  is authorized merely by the presence of workflow source.
- Appropriate Windows media/virtualization rights and a reviewed ordinary-user
  guest image/startup path. No rights are inferred from a manifest string.
- Full decompilation/debugger/video tooling, arbitrary executable tool extension,
  validated submitted-file dynamic profiles and efficient remote retention remain
  beyond the current unverified implementation.

Do not cite pre-10:30 PASS runs as validation of these changes.
