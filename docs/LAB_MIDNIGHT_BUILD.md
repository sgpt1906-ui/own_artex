# Midnight integration window — 6 December 2026

Deadline: 7 December 00:00 IST / 6 December 18:30 UTC.

## Latest verification

See [the concise current verification ledger](LAB_VERIFICATION_2026-12-06.md).
The chronological sections below preserve earlier failures and pending states;
only explicitly newer observations supersede them.

## Phase discipline

Historical build-only instruction (the explicit phase-end and later verification results are recorded below): BUILD was active. Do not run tests, smoke checks, fixture workflows, application startup, builds that execute verification, or push changes that start hosted tests until the implementation phase has explicitly ended. Source inspection and editing are permitted. No prior test result counts as verification of changes in this window.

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

## Historical pre-verification boundary

At the start of this build window no tests had been run. The explicit build-phase end and subsequent verification results are recorded below; this historical paragraph is not the current verification status.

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

### Submitted-worker integration build checkpoint (16:18 UTC)

The earlier bullets describing no registration or remote workflows are historical starting points, not the latest source state. New **unverified** source now includes:

- Explicit policy-gated `android-offline` / `windows-host` controller admission, session-scoped fixed actions/macros, matching model tools and worker-only gateway routes. Default admission remains off.
- A trusted dynamic allocator with independent profile masters, durable dispatch/cancel intentions, exact run correlation, expiring scope, no uncertain redispatch, and bounded reconciliation.
- Separate Android/Windows GitHub-hosted child workflows and session-only configuration bootstrap; Android SDK/KVM/offline namespace setup and Windows pinned pywin32 restricted medium-token/job bootstrap. No hosted invocation has occurred.
- A portable sample-cursor client and remote worker mapping fixed actions to the existing offline Android and direct Windows adapters. Sample/evidence hashes and metadata are checked across ingress and artifact boundaries.
- Bounded live read-only screen/log capture while launched, three baseline observation snapshots over 15 seconds, plus private UI-tree/file artifacts. Live evidence remains untrusted worker content, not independent behavioral proof.
- Dynamic plans reserve a deterministic same-sample static prerequisite; dynamic preparation is not queued until that baseline finishes. Manual fixed actions remain distinct. Reports link static/dynamic sessions and include explicit limitations.
- Main-workflow opt-in dynamic mode, trusted private admission/allocator materialization, clean-environment start/stop and leases, private TCP ingress, all-class key revocation, exact cancellation journaling and restore blocking of old allocations.
- Browser profile/sample reservation/recovery and fixed dynamic actions, live evidence viewers, linked static plan IDs and direct-host warning text. Model launch guidance no longer falsely says dynamic source cannot exist.
- Authored inert/mocked contract tests in `scripts/lab/test_dynamic_submission.py`, **not executed**. New operator/source contract in `docs/LAB_SUBMITTED_WORKERS.md`.

This is not BUILD COMPLETE. Remaining build review includes protocol/platform API compatibility, replay/cancellation edge cases, workflow wiring, UI action recovery, model scope guidance, source-only test coverage and restore invariants. Independent Tailscale identities/ACLs/review references are not generated proof, nor have they been activated. Existing UI browser access and TLS root cause remain unverified. No syntax checker, test, compiler, build, application, emulator, worker, workflow dispatch, push, merge or deployment has run during this window.

Additional source work after that checkpoint: fixed empty-argument UI actions now reserve an account-scoped same-tab operation reference before ingress and retain it across reload/session selection changes; retries reuse the original session/method/operation and validate the acknowledgement identity. Added a private live log viewer that verifies the complete bounded blob before showing an escaped/control-stripped 64 KiB tail. No test execution. Plan advancement now walks a keyset page so many waiting parent plans cannot permanently starve their newer static prerequisites; parent cancellation also requests cancellation of its linked static prerequisite. These are unverified changes, not deployed behavior.

Further build-only integration: private recipe/skill registry now accepts exact-profile fixed dynamic recipes without adding infrastructure or executable-plugin authority; invocation must match the target session profile and still passes controller admission. Android pipe boot/read/write and Windows pipe response waits can now observe the worker's stop event, rather than waiting out long startup deadlines after cancellation. Windows baseline includes a private file manifest and bounded collection (up to eight non-payload workspace files, 4 MiB each / 16 MiB total); original executable identity and byte-identical copies are not automatically duplicated as exported artifacts. Files outside the sample workspace and arbitrary Android file export remain unsupported. Test sources were adjusted/authored but no test, compilation, workflow or deployment has run.

Access build addition: `session_peer_probe.py` and dispatch-only `lab-private-peer-probe.yml` introduce a separately gated diagnostic peer with its own Tailscale identity. It validates a secret-held canonical private Serve origin, requires exclusively tailnet IPv4 DNS answers, connects only to the already validated address, verifies TLS normally with the original hostname, follows no redirects, sends no credentials and emits coarse categories only. It distinguishes DNS/TCP/TLS/HTTP readiness without claiming phone/browser/ACL/auth proof. Mocked contract tests were authored in `scripts/test_session_peer_probe.py`; no probe or test has run. The actual connection failure root cause is still unknown.

Resource-boundary source review also found that deduplicating only uploads could still accumulate identical files in the local emulator/Windows evidence directory. Both runtimes now deduplicate local evidence by kind/SHA and bound unique local evidence to 4,096 objects / 512 MiB, retaining the existing per-artifact and disk-reserve checks. New inert contract source covers Android deduplication/quota, exact-profile dynamic recipe admission, parent/prerequisite cancellation and the multi-page plan walk. These tests remain unexecuted.

Latest source refinements: recipe invocation references now survive same-tab reload under the authenticated account namespace, retaining the same target/version/batch even after acknowledgement; this closes a reload-induced fresh-macro replay risk introduced by dynamic recipes. Model capability output now describes each submitted profile's fixed argument keys, navigation keys, network/boundary limits, static prerequisite and bounded file export without equating admission with readiness. Both the Windows launcher and actual child independently query non-elevated medium token integrity before ingress. Dynamic allocator private policy/state/lock readers enforce bounded owned no-follow files. Main activation now requests private gateway ingress before starting the dynamic allocator. CI source was extended to include the authored independent-peer contracts and source-gate regression cases, but nothing has been pushed or executed.

Read-only inspection of previous CI 47660827359 confirms the failed job is `go`, step `go test -race`; its existing annotation still contains only exit code 1. No failing package/test identity was available from those annotations. The new annotation wrapper has not been run and is not a repair or proof that the old race failure is resolved.

Local source checkpoint commit: `43072cb` (50 files, 2,309 insertions / 139 deletions), not pushed and not verified. Subsequent cancellation review found that an auxiliary linked-static report failure could otherwise delay the parent's cancellation. Parent session cancellation now precedes sibling/report work. Bounded cancelled/failed session-state events bypass ordinary evidence quota backpressure while remaining in the same SQLite transaction and event-sequence journal; actual database/disk failures still propagate. Thus a quota rejection cannot silently prevent the normal stop journal or falsely leave durability high-water unchanged. Additional inert contract source covers report-failure ordering and terminal-stop journaling under quota rejection; still no tests run.

## Explicit source-build phase end — verification may begin

The planned implementation phase has now ended for the supported static + offline Android APK + direct unisolated Windows EXE paths. The end-to-end source inventory is the controller/admission/scoped worker protocol, same-sample static prerequisite, trusted allocator, two hosted child workflows, profile/session bootstrap, Android/Windows adapters, private live screenshots/logs/files, fixed model tools and reusable recipes, browser identity recovery, evidence-linked reports, cancellation/reconciliation, encrypted persistence/restore integration and independent-peer diagnostics. The last source-only fix prioritized parent stop and its durable terminal journal over auxiliary report assembly.

No test, syntax checker, compiler, application, worker, emulator, hosted dispatch, push or deployment ran before this checkpoint. Verification starts only after it. Subsequent code changes should be verification-driven repairs, not claims that earlier unverified code already worked.

This checkpoint is **not full task completion, activation, containment proof or production release**. Dynamic admission stays default-off absent reviewed exact-source policies, distinct configured tailnet identities/ACLs and explicit Windows-host risk acceptance. Android full-network behavior is not implemented by the offline profile; host/provider controls can limit Windows execution/network access. Actual hosted token/desktop/emulator behavior, private UI reachability, previous CI race failure, model tool-call outcomes, encrypted restore and complete uploaded-file end-to-end behavior still need verification. No merge/deployment is authorized merely by this phase marker.

## Post-build verification results (current worktree)

Verification started only after the explicit phase-end checkpoint above.

- Python lab suite: **277 passed** (run twice after the final cancellation changes).
- Independent-peer mocked contracts: **5 passed**; workflow/source guards: **9 passed**; private Serve policy: **8 passed**.
- Snapshot manager clean-restore/corruption/fresh-guard/retention/stop-signal/private broker-ledger checks: **PASS**.
- New Python worker/protocol modules compile: **PASS**.
- TypeScript `tsc --noEmit`: **PASS**.
- Dedicated evidence/recovery/crypto frontend tests: **18 passed**; full discovered frontend tests with alias registration: **277 passed** (18 are included, not additional independent coverage).
- Next static build: **PASS, 34 pages**. This does not validate the Go-hosted API routes, phone browser or private Serve access.
- Biome CI: exit **0**, with **149 warnings / 659 informational diagnostics**, not a warning-free result.
- `git diff --check`: **PASS**.

A formatter command initially expanded to the whole web tree because its Git pathspec was evaluated from the web subdirectory. All 57 formatter-only changes outside the intended web change set were immediately reverted; only intended analysis/recovery formatting remains. No unrelated web behavior changes were retained.

The local sandbox currently has no Go, Docker or PostgreSQL executable on PATH, so no local Go race/Postgres/container/Android/Windows runtime proof is claimed. Hosted CI is the next verification step. No dynamic profile has been enabled, no submitted payload executed, no independent peer probe dispatched and no production image deployed by these results.

### Hosted verification on `d7d8a2f5e17da889ea7c1c8df9eeeb573d4574d2`

Pushed only the current Arena branch after the build phase ended. No production merge/deployment.

- Expanded analysis boundaries run **47673895790: SUCCESS** (parser/durability plus owned Windows source/journal/desktop fixture).
- Integrated private analysis pipeline run **47673895807: SUCCESS** (owned-fixture pipeline and actual-ARTEX integration).
- Foundation run **47673895743**: container isolation, offline Android fixture and native Windows fixture jobs all **SUCCESS** as last observed.
- Main CI **47673901519**: web, Python, shell and vulnerability scan jobs **SUCCESS**; Go stable and Go race jobs still running at last observation. No all-green claim yet.

Owned fixtures and encrypted local-backend roundtrips are not proofs of general submitted EXE/APK execution, remote Drive service availability, filtered Windows token launcher runtime or the user's browser connectivity.

Read-only GitHub API attempts to list Actions secret names and variable names both returned **403 Resource not accessible by integration**. Existing sandbox GitHub access can push and inspect runs but cannot establish the dynamic-worker/private-peer configuration prerequisites through those metadata endpoints. No secret values were requested or retrieved; no gate was weakened and no new credentials were invented.

### Hosted checkpoint finalized

**All four workflows on `d7d8a2f5e17da889ea7c1c8df9eeeb573d4574d2` succeeded:** main CI **47673901519**, expanded boundaries **47673895790**, integrated pipeline **47673895807**, foundation **47673895743**. Main CI includes pinned Go build/vet/plain tests, release cross-compilation, **race tests PASS**, advisory Go-stable build/vet/tests, frontend, Python and vulnerability checks. Prior CI race failure did not reproduce; its historical root cause remains unknown and is not claimed fixed by the diagnostic wrapper.

Added five mocked-only tests for `go-ci-results.py`: exact argument forwarding/no retry, successful output streaming, original nonzero exit with safe package/test identity, rejection of annotation-injection identity, and non-JSON compiler-output preservation. All **5 PASS** locally; wired into Python CI for subsequent runs. No Go process was started by these mocked tests. Additional private/public ingress diagnostic contracts: **6 PASS** locally.

Still no submitted file execution, production merge/deployment, full-network Android runtime, live private UI peer/browser proof or independently configured dynamic worker ACL proof. The infrastructure metadata API limitation above remains unresolved.

### Continued runtime verification, not an end-of-task status

After the source checkpoint the next concrete missing boundary was actual Windows filtered-token execution. `398409a` adds a fixed credential-free `--self-check` mode to the same launcher (no config/payload/command inputs), running a fixed medium-token probe that independently verifies integrity/elevation, executes the repository-owned GUI fixture and exercises the real WindowsHostProcess adapter with hash-verified desktop capture. The hosted Windows runtime check in expanded run **47675800401 FAILED**; previous ordinary Windows fixtures did not exercise this launch path and are not evidence against this failure. Direct log download was blocked by an EOF from the Actions external blob endpoint. `9a64cc9` therefore adds bounded phase/type/Windows-error-code annotations, not raw exception/configuration data, to identify the failing API on the next hosted run. No elevated fallback or policy bypass was introduced.

Dispatched the existing exact-SHA owned offline Android namespace proof on `398409a`: run **47675843778**, queued at last observation. This uses only repository-built APK bytes and no infrastructure secrets; it does not activate a submitted profile or establish the remote submitted chain.

Runtime diagnosis update: hosted annotation on **47676182647 / job146166439062** pinpointed `CreateJobObject(None,None)` raising TypeError. The pinned b311 `WCHAR*` typemap explicitly rejects None; the reviewed fix uses an empty Unicode unnamed-job argument. Two new portable tests cover this signature, suspended-child/job-assignment ordering, no secret-environment forwarding, no resume on assignment failure, and handle closure. The full lab suite now **279 PASS** locally. After that fix, **47676325967 / job146166903148** reached the actual medium-token child and the fixed owned fixture, failing at its **compile** phase rather than token creation. Additional bounded compile-code/exception diagnostics are being added; no ordinary-token runtime success is claimed yet.

Offline Android namespace proof **47675843778: SUCCESS** on `398409a`, including actual owned APK install/launch, UI observation and hash-bound screen/log reads inside the offline runtime. This is stronger current-runtime evidence than the plain emulator fixture, but still not a remotely allocated submitted-APK chain or full-network Android support.

Cancelled redundant superseded verification runs 47675414305, 47675806591, 47675900149, 47676186903, 47676182492 and 47675895648 to release free hosted slots for the current diagnostic and Android proof. Their cancellation is not a passing result. The successful four-workflow source checkpoint remains `d7d8a2f`.

### Operational proofs and missing-configuration inventory

- Private cross-runner session **47676736973 SUCCESS** on `cc6e7b3`: Android worker plus controller session and actual encrypted Drive save/fresh restore. This remains an owned fixture, not a submitted-file proof.
- Explicit private HTTPS **47676739507 FAILED**: annotation records curl35/TLS internal alert, certificate_service_error=true, certificate_succeeded=false; rate-limit/permission/HTTPS-disabled categories false. This identifies a certificate-service failure on that fixture, not the user's phone/production-origin root cause.
- Explicit certificate-free private HTTP **47677710021 SUCCESS**. No silent TLS downgrade or public URL was used.
- Presence-only Actions inventory **47677945328 SUCCESS** bypassed the sandbox metadata-permission limitation without receiving secret values. **Dispatch PAT is present; Android/Windows profile masters, separate profile OAuth IDs/secrets, tags, boundary references, allocated controller origin, peer OAuth IDs/secrets/tag/origin are absent. All dynamic/peer/review gates are false/nonmatching.** This is direct workflow-expression presence evidence, not credential validity or ACL attestation. No gates/configuration were changed by the inventory.

Windows runtime progression: fixed unnamed-job signature, fixed PATHEXT in clean environments, explicit standard handles for the console-less probe, and a user+SYSTEM restricted-token default DACL. With the default DACL fix, the actual medium/non-elevated child successfully compiled and ran the owned GUI fixture; it then failed on the fixed adapter handshake. Opt-in fixed stage markers and explicit UTF-8 pipe streams are under hosted verification. The probe still has no network credentials, sample inputs or policy fallback. The latest local full lab run was **279 PASS**; targeted Windows portable regressions remain **9 PASS**. None of these passes supersedes the still-failing hosted adapter runtime check.


### Windows runtime repair checkpoint

**Expanded run 47678643257 SUCCESS on `26ea21c`**: actual non-elevated medium-token child, job assignment before resume, benign GUI execution, real PowerShell adapter negotiation, and hash-verified desktop capture. The decisive handshake repair was empty-argument validation under StrictMode: `.Properties.Name` on an empty object is invalid; enumerating the properties explicitly preserves exact `{}` validation. New empty-object tests run in the hosted PowerShell journal contract.

**Expanded run 47678885796 SUCCESS on `68b3ab3`**: extended fixed benign EXE bytes through the actual `Runtime.execute` methods for prepare/chunked hash ingress/staging, launch, UI observation, repeated live screenshots/logs, process stdout, bounded workspace file export and stop. This is direct ordinary-user executor proof on a hosted Windows allocation, but uses local fixture byte transport and cannot establish gateway authentication, worker allocation, arbitrary submitted payload success or isolation.

The same local-transport actual-executor extension **PASSED in 47678921556 on `1022363`**, including `package=auto`, real APK installation/launch, UI/live screenshots/logs and stop. It used only fixed repository-built APK bytes inside the offline namespace, not an external submitted file or a production allocation.


### Current-source browser verification underway

Prior actual-ARTEX integration used the published `latest` application image, so it did not prove that the newly built analysis frontend worked in a real browser. `c2ad7a6` closes that verification gap in source: build only the current-source frontend+Go binary stages, copy that binary with its embedded UI into a local verification image based on the existing runtime toolbox, and run a fresh actual ARTEX/controller/Postgres fixture. No image publication or production state is involved. A Chromium check uses only a disposable JWT passed on stdin, uploads fixed inert bytes, reserves a static session through the actual API, reloads/reselects it, cancels it, checks browser exceptions and hashes a real rendered screenshot. All browser requests are confined to that local application origin; no screenshot, token or browser storage is published. Run **47679387411** is queued/running at last observation; not yet a browser PASS.

The top-level UI copy no longer incorrectly says all unknown-file execution is disabled even when a dynamic profile is admitted; it accurately states trusted admission is required and distinguishes offline Android from unisolated Windows.

Dispatched bounded generated-evidence provider/tool verification **47679401429** using the existing opt-in workflow. Only a disposable fixture app receives configured provider authority; no real user state, samples, Drive, PAT or tailnet authority. Outcome pending.


### Browser and real-provider diagnostic checkpoint (17:51 UTC)

Current-source compilation passed, but browser runs 47679387411 and
47680183772 failed. Bounded phase diagnostics then located **HTTP 503 on the
actual browser upload** in 47680943621/job146181589902. The disposable fixture
had configured its MCP client but not the separate trusted application HTTP
proxy. Commit 18d69d1 supplies the actual `ARTEX_ANALYSIS_URL` and private token
file path to that disposable application; real browser rerun pending. This is
not evidence that the user's production proxy has the same fault.

Provider run 47679401429 failed with no finding. After exact finding-body
schema publication, **47680191965 persisted the finding but not its report**,
with a provider rate-limit marker. Run 47680729002 completed three actual
ExecuteExtraTool calls and one schema-discovery call before rate limiting;
its requested finding was absent. No report success is inferred from the
short-circuit verifier. The added `analysis_finalize` reduces the last write
step to one ordered idempotent operation, validates exact finding digest
inclusion in the immutable report, and explicitly reports `atomic:false`.
Four new actual HTTP/storage/failure/recovery tests bring the local lab suite
to **286 PASS**. Read tools are requested in parallel, not provider-by-provider
serial turns. No model execution/report success is claimed yet.

Trusted credential-only bootstrap **47680425150 FAILED** because the existing
ARTEX_LAB_PAT cannot list Actions secret metadata. It generated no keys and
changed no gates. The workflow is exact-SHA, owner-only, preserves all existing
secret values and never exposes its credential to ARTEX, workers, logs or
artifacts. Missing worker OAuth/tags/review/origin prerequisites remain.

Local frontend verification: **277 tests PASS**, TypeScript PASS, Biome CI
PASS (existing repository warnings remain). Hosted fbae32c CI web, Python,
shell, vulnerability and Go-stable jobs PASS; the Go race job is still running
at this checkpoint. Cancelled superseded runs are not counted as passes.


### Current-source Chromium PASS (17:57 UTC)

**47681669910 SUCCESS on c2fbb2f**, actual-artex job146183908364 and pipeline
job146183908553. Real current-source embedded UI and Go binary compiled and ran
against disposable Postgres/controller. Chromium actually uploaded inert bytes,
reserved a static session, reloaded/reselected it, cancelled it, rendered a
full-page PNG and observed **zero uncaught errors**. Rendered PNG SHA-256:
`108a8e2a97e69bb31bd13f2677334cb5e08488ba379d649b999f210cecd7dbe6`.
No image/token/storage was published. This proves the local fresh application
browser path, not phone/private Serve connectivity or remote submitted execution.

**Main CI47680188029 SUCCESS on fbae32c**, including race and Go-stable, web,
Python, shell and vulnerability checks. It predates analysis_finalize; current
source CI remains separately under observation.

Extended browser verification b6c6a8e/run47682238811 is pending: generated
same-session PNG/log/file evidence through the actual HTTP proxy, escaped log
rendering, PNG decoding and actual Playwright download stream SHA-256 check.
The generated fixture never executes a sample or claims remote worker liveness.
Two new seed/proxy regression tests PASS; full local suite refresh pending.

Provider run47681679388 again rate-limited after three actual ExecuteExtraTool
calls; requested finding absent. The next run47682037900 deliberately narrows
the proof to reading one fixed evidence blob and persisting its finding/report,
without redundant capabilities/status calls. This narrower scope is not an
allocation/readiness/autonomous-analysis proof. Result pending.
