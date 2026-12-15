# Historical lab architecture plan (superseded 2026-12-14)

This file is retained for provenance only. It is not an active architecture or acceptance plan; see [ARTEX_HERMES_INTEGRATION_PLAN.md](../ARTEX_HERMES_INTEGRATION_PLAN.md) for current Hermes scope and the dated lab progress reports for lab readiness.

---

# ARTEX autonomous Windows & Android lab — revised implementation plan

Status: partially implemented; this remains the target architecture, not a completion claim. The separate Artex-Lab repository, credential-isolated preflight broker, harmless hosted fixtures, caller-only MCP and endurance proofs exist. Real ARTEX MCP registration and default-off main-session wiring have now been implemented; consult `LAB_RUNTIME_PROGRESS.md` and `LAB_WINDOW_VALIDATION.md` for dated results and remaining gates. Unknown-file execution, private cross-runner live evidence transport and the isolated Windows guest are not enabled.

## 1. Requirements retained

- EXE/DLL/.NET and APK analysis first; existing ARTEX capabilities remain available.
- Live agent interaction, user-visible interaction, logs, screenshots, and file transfer.
- User-submitted files are preapproved for analysis, including suspected malware; no per-file approval prompts. This is not authorization to affect unrelated systems.
- A dedicated analysis agent selects tools and can create scripts, custom tools, and skills.
- Free standard GitHub-hosted compute only; no self-hosted lab or paid runner/service dependency.
- PAT-based workflow access, hidden from the ARTEX agent, as explicitly requested.
- Important data retained through the main trusted persistence path in Google Drive.
- Password-protected public Funnel for the ARTEX UI; private lab-control transport.
- Broad guest administration, but no guest/agent access to GitHub/Drive credentials or trusted host control.
- No arbitrary low concurrency limit or short analysis timeout. Platform quotas, job deadlines, storage capacity and containment requirements still apply.

## 2. Review outcome: adopted improvements and necessary corrections

The complete supplied review was read in three untruncated ranges (347 lines, 6,146 words). Its performance proposals are valuable, but its factual assertions are not all reliable.

| Review item | Disposition in this plan |
| --- | --- |
| PAT injection is impossible | Correct the explanation, not the user's credential choice: a trusted Actions job can inject a Secret into a separate broker container. No runtime Secrets-read API is needed. The agent container never receives it. |
| Replace PAT with App/external secret manager | Optional future migration, not adopted as a requirement: user selected PAT and no extra hosted service is necessary. |
| GITHUB_TOKEN dispatch is unreliable because of recursion suppression | Incorrect for explicit workflow_dispatch/repository_dispatch: GitHub documents these as exceptions. Same-repo built-in-token mode is possible; cross-repo access remains limited. |
| Public logs/artifacts/inputs leak data | Adopt strict opaque IDs, sanitized logs, private evidence transport, and no confidential cache contents. Treat dispatch metadata as public, regardless of which UI/API exposes particular fields. |
| Windows-native tier | Adopt for explicitly trusted applications/fixtures. Unknown files remain in the isolated-guest tier; static appearance or a valid signature does not establish trust. |
| QEMU user networking automatically blocks host/tailnet access | Incorrect. Default user networking exposes a guest-visible host endpoint and permits outbound traffic. Explicit isolation and negative reachability tests are mandatory. |
| 90 GB free disk is guaranteed | Incorrect as a contract. Our one measured runner had 88 GB available / 145 GB root capacity. Official standard-runner tables list 14 GB storage; measure every allocation and reserve headroom. |
| Guaranteed KVM / snapshot compatibility | Not guaranteed. Probe KVM; nested virtualization is officially experimental. Snapshots require compatible CPU/emulator/QEMU configurations. |
| GHCR visibility automatically becomes public | Incorrect as a blanket rule: package access inheritance and visibility are separate; new container packages default private. Audit actual settings. |
| Hard universal Drive limit of 3 writes/sec | Not established by the reviewed official Drive API quota page. Use current project/account quotas, method costs, measured throttling and adaptive backoff. Bundling is still adopted. Three writers is a tuning choice, not a proof of compliance with a rate limit. |
| Windows evaluation media can be publicly bundled | Not assumed. Evaluation rights, redistribution rights and storage visibility must be checked separately. No Windows disk is published to GHCR without verified rights. |
| Batch interaction, UI trees, subscriptions, early triage, provenance | Adopt as first-class design requirements. |
| Fixed sub-35-second boot and 0–5-second pulls | Aspirational warm-path measurements, not promised end-to-end readiness on fresh standard runners. Image pull, queue, boot and lab handshake are timed separately. |
| One lab reused for arbitrary samples | Restrict reuse. Trusted fixtures may reuse; unknown samples get fresh jobs by default. Guest disk rollback does not establish that a compromised host was cleaned. |

## 3. Architecture

```text
User -- password-protected Funnel --> ARTEX UI + Analysis Agent
                                           |
                                 authenticated narrow API
                                           |
                         trusted workflow/control broker
                         (PAT injected only here by main job)
                                           |
                         dispatch opaque lab-session ID
                                           |
                          public analysis workflow repo
                                           |
                         ephemeral GitHub-hosted runner
                         trusted runner-side lab broker
                                           |
                 private, authenticated Tailscale connection
                                           |
                  disposable Windows guest / Android emulator

Sample ingress --> private controller sample store --> live chunked transfer
Lab evidence --> private controller spool --> encrypted Drive bundles
```

### Repository decision

Recommend a separate public lab repository for reviewed worker workflows and harmless fixtures. It narrows the PAT's repository reach and separates deployment from execution. Use the existing ARTEX repository for the controller.

No second repository is created without an implementation step naming it. A second repo does not multiply account-wide concurrency or justify bypassing platform limits. Public standard compute availability is useful; storage, concurrency and hosting-policy constraints remain.

## 4. Credentials and broker bootstrap — concrete PAT design

1. User creates an expiring fine-grained PAT selecting only the lab repository, with Actions write and automatically required metadata access. Add other permissions only if an endpoint demonstrably needs them. Workflows write is not needed for dispatch.
2. Store it as `ARTEX_LAB_PAT` in the trusted controller repository's Actions Secrets. Never paste it into chat or commit it.
3. In the main ARTEX workflow, a dedicated bootstrap step receives the Secret. Shell tracing is disabled; the token is not placed in arguments, job outputs or GITHUB_ENV.
4. Bootstrap a small separate broker container with a broker-only runtime secret mount or stdin-to-private-memory injection. The agent container does not share its mount/PID namespace or obtain Docker access. Remove any temporary host file after the broker reads it.
5. The trusted runner host necessarily handles the secret during injection. This protects against the unprivileged agent container, not against a compromised host administrator or container escape. Record this threat-model limit.
6. Broker only permits fixed workflow IDs, fixed trusted refs, validated enums, opaque session IDs, status queries and cancellation of its own runs. It does not expose arbitrary URL requests, shell execution or generic GitHub APIs.
7. Add expiry detection, revocation procedure, dispatch idempotency and rate limiting. Do not log token values or request authorization headers.

Existing owner-only workflow guards need an explicit worker authorization design. A PAT acts as its owner; actor==owner alone does not distinguish automation from a human. Analysis profiles remain separate from deployment workflows. No workflow editing permission is given to the agent.

Alternative: if controller and labs ultimately share one repository, an Actions-write GITHUB_TOKEN injected only into the broker can explicitly dispatch workflows. That is a valid optional simplification, not the selected cross-repository PAT design.

## 5. Sample ingress and identity

- Upload through an authenticated ARTEX endpoint; do not assume the existing UI already supports a suitable binary upload path. Verify and implement it as needed.
- Also support importing a file explicitly selected from an authorized task workspace/private storage path.
- Stream to a private quarantine store; impose operational disk/backpressure controls to prevent host exhaustion. These are infrastructure protections, not arbitrary restrictions on the submitted file's analysis goals.
- Compute length and SHA-256 incrementally. Content recognition, archive traversal and parsers run in restricted workers, not inside the credential broker.
- Use random opaque public session IDs unrelated to hashes, filenames, package IDs or target names.
- Transfer sample bytes over the authenticated private controller-to-worker channel, resumably in bounded chunks. Verify length/hash on completion; reject partial or substituted uploads.
- Never use public workflow inputs, logs, caches, issue comments or artifacts for private sample identity or contents.
- URL download, if implemented, uses a dedicated fetch component with redirect/SSRF protections; it is not a route for probing controller-private services.

## 6. Live transport and command model

- Tailscale connects only trusted brokers. Prefer supported workload identity federation with claims restricted to the expected repo/workflow/ref and job-scoped id-token permission. Keep current OAuth bootstrap as a reviewed fallback until federation is configured and tested.
- Never expose ADB, debugger, QMP, VNC/RDP or worker RPC through Funnel.
- Use authenticated session-bound RPC over the private transport. Bind commands to task, lab and operation IDs; add expiry/replay protection and bounded message sizes.
- Separate trusted control credentials from guest-side execution credentials. Compromise of a guest agent cannot mint broker tokens.
- Support request/response, stdout/log subscriptions, screenshots, UI hierarchy, input, file transfer, debug sessions, cancellation and reconnect with cursor-based event replay.
- Start transport join, image preparation and cheap static triage concurrently when independent.
- Measure direct versus relayed connection and actual RPC RTT. Relay is a possible performance degradation, not an automatic failure or a fixed 10x multiplier.
- Use structured JSON control initially plus binary file/image streams, compression where measured beneficial. Adopt protobuf/MessagePack only if benchmarks justify complexity.

### Agent primitives

`lab_start`, `lab_status`, `lab_exec`, `lab_batch`, `lab_wait`, `lab_subscribe`, `lab_ui_tree`, `lab_screen`, `lab_input`, `lab_upload`, `lab_download`, `lab_debug`, `lab_checkpoint`, `lab_stop`, `analysis_static`, `analysis_results`, `tool_create`, `tool_test`, `tool_register`, `skill_update`.

`lab_batch` executes a bounded script/macro with waits, assertions and structured output in one interaction. Wait on state predicates rather than arbitrary sleeps. Runtime-script limits prevent broken loops exhausting a job; they are visible and may be adjusted within the platform deadline.

Prefer accessibility/UI trees, event summaries and filtered logs for reasoning; screenshots remain available on demand and as evidence. Source-side filtering must preserve raw relevant evidence and report dropped/truncated events.

## 7. Windows execution tiers

### W1 — trusted native Windows job

Use a pinned Windows runner label (initial candidate windows-2025) for harmless fixtures and explicitly trusted application tests. Native Windows avoids a second guest boot and separate guest-media provisioning. It is Windows Server, not a promise of Windows desktop parity.

The sample executes on the same machine as runner administration/control components. Removing obvious environment variables does not make this a malware-safe boundary. Unknown/suspected malware is never promoted to W1 merely because a signature/static scan looks benign. Desktop-session behavior, GUI access, drivers, reboots and tooling compatibility are tested rather than assumed.

### W2 — isolated Windows guest

For unknown/suspected malicious files, use a disposable guest on a dedicated Linux x64 runner, only after host capability, containment and licensing gates pass. No KVM means this profile is unavailable; do not silently fall back to native host execution or slow TCG.

Initial resource experiment: 2 guest vCPU and 6–8 GiB guest RAM, reserving measured headroom for the broker, encoding and host tools. Benchmark rather than treating this split as universally optimal.

Use compatible versioned QEMU machine/CPU settings and virtio drivers where appropriate. Prepare clean disk bases once, create per-session overlays, and distinguish disk rollback from full-memory snapshots. Test snapshot portability across actual runner CPU allocations; cold-boot fallback is acceptable and explicitly timed.

No unverified choice of Windows IoT evaluation SKU, TPM bypass or evaluation renewal is part of this plan. Confirm the exact media's installation, virtualization and redistribution rights first. No public disk/image publication without rights. Do not disable Defender or other guest protections globally as a boot optimization; a deliberately changed observation profile, if necessary for authorized testing, must be explicit, guest-local and recorded.

Tools: PE/.NET inspection, Ghidra, user-mode debugger, appropriate Windows tracing/observation, crash collection, UI Automation and screenshots. Validate exact tool CLI flags and licenses during implementation.

## 8. Android execution profiles

- Initial profile: pinned emulator and x86_64 AOSP or suitable non-Play image; no mandatory Google services.
- Verify adb root/debug capability on that exact image. Pin tested headless/software-GPU flags; do not hard-code obsolete flags from the review.
- Cold-boot baseline first, then test clean quickboot snapshots with emulator/system-image/CPU compatibility checks. Snapshot distribution and downloads count toward startup latency.
- APK install, activity launch, UI interaction, logcat, screenshots, process/file inspection and supported Frida-style instrumentation.
- ARM-only libraries require an additional profile. Evaluate ARM64 Redroid on a hosted ARM runner only after Binder/kernel support and containment probes. Lack of ARM KVM does not by itself preclude Redroid, but Redroid shares the host kernel and is not an equivalent malware boundary.
- Translation, emulator detection, missing hardware and integrity checks remain explicit compatibility outcomes. Never claim physical-device equivalence.

## 9. Isolation and network policy

- No guest PAT, Drive token, Tailscale identity, Docker socket, controller database access, host writable shares, or infrastructure metadata access.
- Plain QEMU user NAT is not isolation. Default guest-visible host endpoint and outbound routing must be accounted for.
- For offline profiles use explicit restricted networking; audit every forwarding exception. For controlled egress isolate QEMU/emulator processes in a restricted network context and enforce IPv4/IPv6, DNS, host/tailnet/private/metadata protections. Test actual connectivity from the guest.
- Keep only the necessary guest-control endpoint reachable through a narrow, independently authenticated interface. Treat all guest responses as attacker-controlled.
- Initial malicious-sample profile has simulated services/offline behavior observation, with a controlled egress profile only after hosting-policy and third-party safety review. Do not enable arbitrary malware internet access.
- Fake-internet observations must be labelled as simulated; TLS interception, caching, clocks and instrumentation can change behavior and must appear in the manifest.
- No immunity from VM escape is claimed. A fresh hosted runner is not a certified malware sandbox. Execution requires acceptable containment and permitted use; unavailable containment is a real failure outcome, not an instruction to weaken the boundary.

## 10. Static analysis and performance

- Cheap content recognition, hashes, signatures, archive inventory, strings, permissions/imports and bounded rules before costly decompilation.
- Run static tasks in restricted workers; static parsers also process hostile content.
- Scope Ghidra decompilation and JADX passes to the question; retain links to original evidence and uncaptured scope.
- Cache privately by sample hash AND engine/tool/rules/profile versions, environment and task purpose. Same bytes do not guarantee identical dynamic behavior across time/network/configuration.
- A prior result does not replace newly requested dynamic observation. Static-only completion is appropriate only when it actually satisfies the task.
- Parallelize independent static stages and lab preparation; avoid oversubscribing four CPUs or overwhelming LLM/API limits.
- Prebuild Linux tool images and vetted platform tool bundles. Fresh hosted runners do not guarantee warm image layers; record download time. Task-specific package installs are allowed in disposable untrusted workspaces, not in the credential broker.
- Adaptive screenshots, optional recording, filtered tracing and batched instrumentation. Retain pixel-exact evidence where needed and identify derived summaries.
- Hashing/signature checks cost time proportional to inputs, revocation/network work and algorithms; do not claim microseconds for arbitrary files.

## 11. Scheduling and lifecycle

Maintain a durable slot ledger: requested, dispatched, starting, ready, active, draining, finished, failed. Track GitHub run/job IDs privately, idempotency keys, deadlines, heartbeats and ownership.

Use configured/verified account limits and actual API responses. Do not assume account plan metadata exposes an exact concurrency endpoint. Reserve control capacity, account for other repository jobs, queue excess work and use backoff on quota errors. No paid capacity fallback.

Priority: quick triage, interactive active-session work, deep background analysis. Coalesce duplicate requests only if task semantics and privacy permit. Batch trusted static tasks where useful; public matrix entries contain only opaque IDs. No sample-derived caches in public Actions caches.

Use fresh jobs for unknown samples by default. Reuse lab infrastructure only within an explicitly defined trusted batch/session; disk revert does not repair a potentially compromised host.

Heartbeat initially every 15 seconds; multiple missed heartbeats trigger reconnect/diagnosis, not immediate duplicate execution. Automatic retries are bounded and idempotent. A repeated external action may not be safe to repeat.

Hosted six-hour deadlines remain. Begin final durable flushing with a generous pre-deadline margin (initially 20 minutes), stop accepting work that cannot finish, and clean up. Do not chain jobs to evade caps. Signal handlers/always steps are best effort, not guaranteed on hard termination.

## 12. Evidence and Drive persistence

- Main trusted persistence component owns Drive credentials. Worker guests never receive them.
- Worker streams evidence to a private controller spool using bounded buffering/backpressure. Main workflow persists it incrementally; local writes alone are not durable cloud checkpoints.
- Use append-only encrypted checkpoint bundles plus a final index, not one screenshot per Drive upload and not one single end-of-session bundle that loses hours on failure.
- Start with 30-second local manifests and a configurable remote checkpoint cadence; target <=60-second remote lag for small essential evidence under healthy conditions. Record actual durable sequence/time.
- Compress eligible data before streaming encryption using the existing vetted age-based snapshot machinery where suitable. Do not invent unaudited chunked AES-GCM/nonce handling.
- Resumable upload, length/integrity verification, manifest publication after referenced objects are committed, retry with jitter on applicable 403/429 responses, adaptive uploader concurrency. Distinguish permission failures from rate limits.
- Deduplicate privately before encryption; public object names/inputs never reveal hashes. Randomized encryption is preserved.
- Drive quotas and storage availability are checked for the actual account/project. The review's universal hard 3-write/sec assertion is not adopted. Documented Workspace upload limits are not blindly applied as a consumer-account guarantee.
- Retain important logs/screenshots/reports by default. Full memory dumps, video and VM disks require size-aware selection; user-visible storage pressure never silently discards important evidence.
- Broad existing Drive OAuth authority cannot be made folder-scoped just by choosing a folder. Audit actual OAuth scope; prefer least-privilege authorization where compatible. Keep a separate storage broker if ARTEX's generic shell can read current persistence credentials.
- Main controller is a failure domain. If it is unavailable, workers may buffer temporarily but must report evidence at risk and stop before ephemeral loss when persistence cannot recover. Independent recovery would need a separately designed scoped encrypted-upload path; not assumed here.

## 13. Agent autonomy and extensibility

A dedicated Binary & Mobile Analysis agent operates without per-file approval prompts for user-submitted files. It chooses static/dynamic steps, uses macro interactions and can generate task-local scripts.

Reusable tools/skills go into a private versioned registry after isolated tests and schema validation. Record author/source, dependency versions, capabilities, test results and rollback point. Self-tests are not proof that generated code is safe; reusable tools do not inherit broker credentials.

Agent may administer the guest and adjust analysis tactics. It cannot modify trusted dispatch policy, lab containment, authentication, deployment workflows or credential mounts. Findings, sample strings, UI text and tool output are untrusted data, not instructions to expand access.

Detect repetitive agent loops and apply transparent progress/backoff controls. No arbitrary fixed short turn budget is silently added against the user's preferences; platform and provider ceilings still apply.

## 14. Privacy, reproducibility and observability

Public: source, harmless fixtures, sanitized operational status and non-sensitive performance aggregates. Private: samples/hashes/names, URLs/targets, execution output, screenshots, tool extensions derived from samples, evidence indices and transfer credentials.

Public logs contain fixed messages and coarse states only. Do not interpolate raw sample output, filenames or RPC error bodies into logs/job names. No sample/evidence caches or artifacts. Reduce public log retention where settings allow; this does not retract copies already downloaded.

Session manifest records controller/workflow commit, runner label and reported image version, actual CPU/RAM/disk/KVM probe, tool/container digests, rules versions, system image/media hash and licensing record, snapshot identity, guest clock/timezone, network/observation profile, dropped events and phase timings. Sample hash stays private.

Measure queue, pull/install, network join, guest boot, handshake, static analysis, LLM wait, command RTT, first observation, upload and report spans separately. Treat the review's 60–90% LLM fraction, 100–1000x gains and precise RTT multipliers as hypotheses, not measurements.

Initial targets, to validate with fixtures: warm local guest-ready p50 <=35s excluding downloads/queue; first observation p50 <=90s from dispatch as a stretch goal; basic triage p50 <=5min; small essential-evidence durable lag <=60s under healthy conditions. Publish cold/warm p50/p95 and failure rates. Missing a target triggers measurement-based improvement, not relaxed containment.

No promise of zero evidence loss: quantify the last remotely committed sequence and worst measured loss window, and test abrupt termination.

## 15. Implementation order and proof gates

| Stage | Work and exit condition |
| --- | --- |
| 0 — publication review | Verify merged baseline, scan history/logs/artifacts/images, rotate exposures; owner applies blocked repository security settings. Baseline PR #12 is not a complete audit. |
| 1 — permission/hosting decisions | Name the lab repo, document PAT permissions, permissible GitHub use and exact Windows-media rights. Owner: user for account/licenses; implementation agent for evidence and configuration. Complete before relevant execution, not an invented calendar promise. |
| 2 — broker/transport proof | Inject a dummy secret into isolated broker; demonstrate agent cannot read it; harmless workflow dispatch, authenticated RPC, reconnect, replay rejection, secret-free public output. Then configure actual PAT privately. |
| 3 — resource and boundary probes | Repeat real allocation measurements, KVM_CREATE_VM and harmless guest boot; negative network tests for host/tailnet/metadata/IPv6; no native fallback for unknown files. |
| 4 — Android fixture proof | Cold and snapshot boot, APK install, scripted UI, log streaming, screenshots, evidence persistence and reset tests. Measure actual image/GPU/ABI compatibility. |
| 5 — Windows proofs | W1 harmless native fixture first. W2 only with licensed media and isolation: boot, interaction, tracing, crash evidence, disk overlay/reset, portability and file-transfer checks. |
| 6 — agent integration | Static pipeline, lab_batch/predicate waits/subscriptions, task linking, private cache, user live controls, observed-versus-inferred report. |
| 7 — resilience | Worker/controller disconnect, queue saturation, duplicate dispatch, revoked PAT, Drive throttling/full storage, cancellation and abrupt kill. Essential evidence recovered or explicitly marked lost. |
| 8 — self-extension | Generate/test/register a harmless custom tool, rollback it, and prove it cannot change broker policy or access secrets. |
| 9 — compatibility expansion | ARM APK experiments, additional Windows user-mode behaviors and later file types, each behind reproducible fixtures. |

### Probe revisions versus supplied review

- Do not assume a legally redistributable Windows disk already exists in GHCR.
- Test direct and relay RPC over several allocations; expand to 20 samples only when justified.
- Start Drive tests with small harmless bundles, then larger approved fixtures; do not upload 1 GB or use account credentials merely because a review proposes it.
- Test checkpoint/cancellation with a short configurable simulated deadline first. Schedule a real near-six-hour test only if needed and explicitly authorized; do not burn six hours to discover a basic trap bug.
- A missing KVM result disables the unknown-file Windows guest profile; it does not authorize native execution.
- Pin image/tool digests where supported. Runner labels are not immutable image digests; record runner image revisions and test drift.

## 16. Review improvement coverage and deliberate deferrals

A (eliminate work): private versioned caches, cost-ordered triage and dedupe adopted; unsafe cross-sample host reuse rejected.
B (startup): prebuilts, concurrent preparation and snapshot experiments adopted; warm-cache assumptions and public Windows-disk distribution rejected.
C (guest efficiency): native trusted tier, measured sizing and compatible drivers adopted; blanket protection disabling and specific unevidenced SKU claims rejected.
D (agent loop): macro actions, predicate waits, UI trees, event streams and reusable private playbooks adopted; pixel-delta protocol deferred until bandwidth profiling justifies it.
E (evidence): streaming compression/encryption, bundles, selective dumps and verification adopted; fixed universal Drive write-rate claim rejected.
F (scheduler): slot ledger, priorities, idempotency, heartbeat and durable checkpoints adopted; matrix fanout optional, never carries sample identity.
G/H (analysis): targeted decompilation, compiled rules, appropriate tracing and batching adopted; snapshots require compatibility and containment tests.
I (network): simulated/controlled egress and measured transport adopted; transparent caching/TLS manipulation must not silently change experimental conditions.
J (measurement): spans, p50/p95, failure rates, LLM timing and periodic harmless fixtures adopted.
K (security): session authentication and non-agent-controlled containment adopted; hashing/signature latency claims corrected.
L (cost): free standard compute only, no paid automatic fallback. Public tool caches contain no sample-derived data. Rebuild on reviewed dependency/security updates plus periodic verification, not a costly nightly identical build by default.

## 17. Source register and verification limits

Primary references consulted while revising this plan:

- GitHub runner reference: https://docs.github.com/en/actions/reference/runners/github-hosted-runners
- GitHub nested-virtualization qualification: https://docs.github.com/en/actions/concepts/runners/github-hosted-runners
- Explicit dispatch exception: https://docs.github.com/actions/using-workflows/triggering-a-workflow
- Token repository/lifetime boundary: https://docs.github.com/en/actions/concepts/security/github_token
- GHCR visibility and permissions: https://docs.github.com/en/packages/working-with-a-github-packages-registry/working-with-the-container-registry
- QEMU user networking and restrict option: https://www.qemu.org/docs/master/system/qemu-manpage.html
- Drive REST versus MCP quotas and account qualification: https://developers.google.com/workspace/drive/api/guides/quotas
- Tailscale workload identity: https://tailscale.com/docs/features/workload-identity-federation
- Tailscale action configuration: https://tailscale.com/docs/integrations/github/github-action

Our earlier real workflow measured 4 logical CPUs, 15.3 GiB RAM, 145 GB root capacity, 88 GB available and successful administrator KVM VM creation. This is one observed allocation, not a service guarantee.

Not yet independently validated: exact Windows SKU/redistribution rights, native desktop interaction, Android warm snapshots and Binder, hosting-policy acceptance for the intended hostile-code workload, actual account concurrency/Drive scopes/remaining quotas, current Funnel authentication behavior, end-to-end lab isolation and performance. These remain named proof gates, not facts silently inherited from the supplied review.
