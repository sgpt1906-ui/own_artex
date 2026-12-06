# Submitted EXE/APK workers — source contract, not deployment proof

Status: **SOURCE BUILD PHASE ENDED; RUNTIME VERIFICATION IN PROGRESS**. The source/unit/integration checkpoint on `d7d8a2f` passed all four hosted verification workflows, including Go race tests. This does not establish submitted execution, browser access, containment or production availability. The medium-token Windows bootstrap/adapter proof passed on `26ea21c`; the actual fixed Windows executor chain passed on `68b3ab3` (run `47678885796`). These use benign repository-owned bytes and local transport, not deployed submitted execution. Admission remains default-off.

## End-to-end design

1. The authenticated ARTEX analysis UI or model tools import an authorized file. The controller stores immutable hash/length identity in quarantine; importing does not execute or analyze it.
2. A retry-stable submitted plan selects `android-offline` or `windows-host`. Admission is disabled unless the trusted overlay receives an exact-reviewed-source policy. A fixture is never substituted for an uploaded file.
3. The submitted plan reserves a deterministic linked **static baseline plan for the same sample**. Static metadata, available supplemental tools and the deterministic assessment/report run under their existing policies. A failed, blocked, lost or cancelled prerequisite prevents the dynamic macro from being queued. Static analysis alone never escalates to execution.
4. Once the static prerequisite finishes, the controller atomically queues prepare, launch, bounded observation, screen, logs and stop. Windows automatic file export is capped at eight files, 4 MiB per file and 16 MiB total, excluding the original staged executable and byte-identical copies. Manual fixed actions are separate explicit requests; they do not claim the static prerequisite ran.
5. The trusted dynamic allocator sees only admitted requested sessions with an explicitly queued preparation operation. It reserves dispatch intent and an expiring session/profile token digest before its GitHub call. An uncertain dispatch is reconciled using exact workflow/title/SHA/actor; it is never repeated automatically.
6. A separate free GitHub-hosted worker checks its actual resources before sample ingress, joins an independently scoped Tailscale identity, and derives only its session/profile communication token. The workflow environment's profile master is not written to the worker configuration or forwarded to the payload process.
7. The controller's private TCP gateway on port 8793 permits only fixed scoped worker routes. HTTP here is carried over the encrypted tailnet, restricted to a literal `100.64.0.0/10` address; this is not public HTTP and does not downgrade UI HTTPS. No redirects, ambient proxies, caller API routes, workflow selectors or infrastructure credentials are accepted by the worker client.
8. Sample ingress validates offset, total length and SHA-256 on every chunk and verifies the final local file before preparation. No uncertain external action or completion is replayed.
9. Screenshots/logs/UI trees/files go directly into private hash-indexed evidence. While a manually controlled launched session waits for new operations, serialized read-only screen/log snapshots occur at most once every 30 seconds. The fixed baseline observation also records three snapshots over 15 seconds. Unchanged artifacts are deduplicated by the worker. Automatic live capture stops after 600 capture rounds or 256 MiB of uploaded live evidence; explicit requests retain controller quotas. A failed capture/transport stops the worker rather than executing blind.
10. Completed plans assemble evidence-linked worker assertions, static-plan links and explicit limitations into immutable private reports. A finished baseline is not exhaustive malware analysis or a malicious/benign verdict.
11. The existing periodic encrypted evidence checkpoint includes samples, operations, plans and immutable blobs. Recent local sequence numbers remain at risk until the remote locator commits. Restore deletes worker keys and blocks prior allocations; in-flight work becomes lost/ambiguous, never silently dispatched or replayed. Drive encryption is not writer authentication or antirollback.

## Two different execution boundaries

### `android-offline`

The Linux worker uses a dedicated no-Google Android 35 emulator SDK inside the existing bubblewrap offline filesystem/network namespace, with KVM checked on that actual allocation. APK package identity is decoded with the SDK tool **inside** the namespace, not in the credential-bearing host process. There is no native-host or online-emulator fallback. If a unique live app PID is unavailable after a crash/exit, logs are explicitly labeled as bounded dedicated-emulator logs instead of being falsely labeled PID-filtered output. Arbitrary Android file export is not offered.

Namespace configuration, a successful owned fixture and a succeeded worker acknowledgement do not independently attest containment of a hostile APK, emulator or SDK. Full-network Android behavior is outside this offline profile.

### `windows-host`

The Windows worker runs **directly on the disposable GitHub-hosted Windows machine**, as requested; it does not pretend a VM was provisioned. A pinned pywin32 bootstrap creates a filtered medium-integrity ordinary-user token, starts the fixed worker suspended, assigns it to a kill-on-close job and only then resumes it. The worker and PowerShell adapter independently reject administrator execution. Failure has no elevated fallback, execution-policy bypass, password creation or VM substitution.

This is **not malware isolation**. Same-account tampering, runner-host compromise, evidence manipulation, host-visible residual data and lateral access must be considered. A clean environment, session token, job object and ephemeral runner do not make the host credential-free or tamper-proof. Windows API, medium-token desktop capture and the fixed executor have now passed hosted checks with benign owned bytes; hostile-payload behavior, remote allocation and cleanup/tamper boundaries remain unproven. Provider policy, antivirus or platform controls may refuse a payload; this implementation does not disable those controls or promise unrestricted execution/network access. File export is bounded to relative paths under the sample workspace; reparse/traversal paths are rejected by the fixed agent, without claiming hostile-host race resistance.

## Trusted activation configuration

Keep the normal UI's Tailscale Serve setting independent of worker ingress. No public URL is required.

Main workflow input `analysis_dynamic_mode` is `none` by default; explicit values are `android`, `windows`, or `both`. Existing `analysis_worker_mode` independently selects static/fixture allocators. A dynamic plan's local static baseline does not require the remote static toolbox unless supplemental static tools were independently enabled.

The overlay requires these trusted repository variables before admitting submitted sessions:

- `ARTEX_ANALYSIS_REVIEWED_SHA`: the normal experimental overlay's exact immutable source/image revision.
- `ARTEX_DYNAMIC_REVIEWED_SHA`: independently reviewed exact source revision for the submitted chain.
- `ARTEX_WORKER_INGRESS_REVIEWED_SHA`: exact revision approved for private worker ingress.
- `ARTEX_WORKER_ACL_REVIEWED=true`: separate review of real tailnet ACLs, not a generated assertion that ACLs work.
- `ARTEX_ALLOCATED_CONTROLLER_ORIGIN`: literal private tailnet IPv4 HTTP origin on port 8793.
- `ARTEX_DYNAMIC_ANDROID_ENABLED=true` and/or `ARTEX_DYNAMIC_WINDOWS_ENABLED=true`: independent child-workflow gates.
- `ARTEX_WINDOWS_HOST_RISK_ACCEPTED=true` for Windows admission and child allocation.
- `ARTEX_ANDROID_BOUNDARY_REVIEW` and `ARTEX_WINDOWS_BOUNDARY_REVIEW`: bounded 64-character lowercase hexadecimal review references, not runtime attestations.
- `ARTEX_DYNAMIC_ANDROID_TAG` and `ARTEX_DYNAMIC_WINDOWS_TAG`: **different**, narrowly scoped worker tags reviewed in the actual tailnet ACL.

Required independent Actions secrets:

- `ARTEX_LAB_PAT`: selected-repository Actions dispatch/read/cancel credential, trusted host only; never exposed through ARTEX or to sample jobs.
- `ARTEX_ANDROID_WORKER_DERIVATION_KEY` and `ARTEX_WINDOWS_WORKER_DERIVATION_KEY`: distinct random profile masters, also different from fixture/static masters and PAT.
- `TS_ANDROID_OAUTH_CLIENT_ID` / `TS_ANDROID_OAUTH_CLIENT_SECRET` and `TS_WINDOWS_OAUTH_CLIENT_ID` / `TS_WINDOWS_OAUTH_CLIENT_SECRET`: separately scoped worker identities, not the controller/UI identity.

Do not set reviewed-SHA or ACL-review variables just to bypass a gate. Readiness/ACL review and hosted execution remain required operational work. No secrets should appear in chat, reports, artifacts, caches, sample processes or model tool responses. The source does not attempt to retrieve existing secret values.

The main workflow resolves a dynamic-only or all-worker gateway as appropriate, materializes owner-only admission/allocator policies, starts a clean-environment trusted allocator, and enables only private TCP Serve. Shutdown stops dynamic/fixture/static allocators and the base consumer before quiescing state. Quiesce revokes all worker key classes, journals exact known-run cancellation once and reports unresolved runs without pretending cleanup occurred.

## Verification work still required after BUILD COMPLETE

Authored `test_dynamic_submission.py` covers admission, scoped derivation, uncertain dispatch, fixed arguments, macro identity, claims, cross-session artifact rejection, baseline prerequisite/reporting, gateway routes and shutdown revocation. These contracts passed as part of the **279-test Python lab suite** after the explicit source-build phase ended. Neither mocked tests nor compilation can establish hosted worker behavior.

Post-build verification must include source/type/workflow checks, regression suites, actual ordinary-token Windows bootstrap, hosted offline-APK ingress, per-session cross-scope denials, real remote live screenshots/logs/files, cancellation during startup and launch, encrypted checkpoint/restore, provider tool-call outcomes, and independent-peer browser access to the chosen private UI origin. Do not use a green startup job or Tailscale ping as a substitute for the browser/Serve/TLS checks.

## Reusable private tooling

Versioned declarative recipes may compose only existing fixed actions for the exact selected static, fixture or admitted dynamic profile. Dynamic recipes contain no arbitrary parameters, commands, code, host destinations or new execution authority; the invocation still passes admission and immutable macro deduplication. Skill Markdown remains untrusted text, never executable policy. UI fixed-action references contain only session, operation and fixed method, persisted before ingress and retained across reloads until a matching acknowledgement is observed.

The live log viewer follows indexed log artifacts, validates cursor identity and the complete bounded SHA-256, and renders only an escaped/control-stripped 64 KiB tail. Artifact download remains separate and must not be interpreted as permission to execute a captured file in the browser or on the controller.

## Separate UI peer diagnostics (not a sample worker)

`lab-private-peer-probe.yml` is dispatch-only and default-off. It requires `ARTEX_PRIVATE_PEER_PROBE_ENABLED=true`, exact `ARTEX_PRIVATE_PEER_PROBE_REVIEWED_SHA`, its own `ARTEX_PRIVATE_PEER_PROBE_TAG`, independent `TS_PROBE_OAUTH_CLIENT_ID` / `TS_PROBE_OAUTH_CLIENT_SECRET`, and secret `ARTEX_PRIVATE_UI_PROBE_ORIGIN`. The secret origin is the normal UI's canonical `https://node.tailnet.ts.net` or explicitly chosen `http://node-http.tailnet.ts.net`, never the worker gateway and never placed in dispatch metadata.

This peer receives no Drive, selected-repository PAT, provider or sample authority. DNS answers must all be tailnet IPv4 addresses; connections use the validated numeric address, while HTTPS retains hostname/certificate validation. It sends only unauthenticated fixed root/readiness GETs, follows no redirects and discards bounded bodies. Output contains coarse failure categories, not URLs, addresses, certificates or response data. An independent peer result helps separate failure layers but **does not prove phone reachability, browser rendering, authentication correctness or an audited ACL**. No independent UI peer probe has been dispatched; its distinct credentials and review gates remain unconfirmed.

Local artifact retention is also bounded independently of remote upload deduplication: Android and Windows runtimes cache identical kind/SHA artifacts and cap unique local evidence at 4,096 objects / 512 MiB. Per-artifact, free-disk and controller quota checks still apply. A capacity rejection stops collection explicitly; it is not evidence that the sample produced no output.

## Current operational evidence and gaps

Actual owned private cross-runner session and encrypted Drive fresh restore passed in run `47676736973`. Private HTTPS run `47676739507` failed with a certificate-service error/TLS internal alert; explicitly selected private HTTP run `47677710021` passed. Neither proves the user's normal browser session.

Presence-only inventory `47677945328` established that the dispatch secret exists, but the separate Android/Windows masters and OAuth credentials, worker tags/boundary references, allocated controller origin and separate UI-peer credentials/origin/tag are absent; dynamic/peer/review gates do not match. The inventory receives only booleans from Actions expressions, never the secret values. These missing prerequisites must not be replaced with the controller's broader credentials or false review assertions. The sandbox's Actions secret/variable metadata API access returned 403.
