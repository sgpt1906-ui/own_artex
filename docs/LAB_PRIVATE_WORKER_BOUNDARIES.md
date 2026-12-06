# Private worker boundaries — source-only deployment design

**BUILD ONLY / UNVERIFIED.** Nothing in this document authorizes testing,
activation, a workflow run, a push, a secret read or a public endpoint change.
The December 6 build-only restriction still applies. Existing earlier harmless
fixture results do not validate this new allocation/gateway source.

## Authority matrix

| Component | Allowed authority | Must not receive |
| --- | --- | --- |
| ARTEX caller | Private caller token, selected task-workspace file import, fixed analysis API | PAT, worker derivation masters, Docker socket, Drive configuration |
| Analysis controller | Quarantine/evidence database, caller validation, hash-only expiring worker-key rows | PAT, derivation masters, Docker socket, Drive keys |
| Trusted allocator | Selected-repo Actions PAT, one profile-specific master, fixed reviewed policy | Caller-controlled workflow/ref/image/URL |
| Private worker gateway | Fixed path forwarding to controller; no credentials at rest | Caller token, sample-store mount, state database, PAT/Drive/master keys |
| Static runner bootstrap | Independent static derivation secret, one reserved job UUID, fixed private origin | PAT/Drive credentials, caller token |
| Static runner process | One derived job token and its matching approved image | Derivation master in parser process/container |
| Static parser container | One immutable payload mount, fixed tool name, read-only filesystem, no network | Any worker/caller credential, host state, Docker socket |
| Harmless Android worker | Separately derived fixture-session token, repository-owned fixture | Submitted APK, static worker token, PAT/Drive/caller/master keys |
| Trusted uploader | Dedicated Drive remote configuration and age public recipient | Need for decrypting old evidence or caller-side Drive authority |

Derivation domains differ for static tool jobs and harmless fixture sessions.
Use **independent** masters and OAuth clients anyway. A matching HMAC/hash proves
possession of the scoped credential, not an attested guest or safe parser.

## Private ingress topology

The optional overlay `--worker-gateway static|fixture|both` adds a credential-free
`lab-worker-gateway` container. It joins the private controller network and a
separate internal `analysis-worker-ingress` network shared with the Tailscale
sidecar. It publishes **no host port**. The ARTEX public UI remains a separate
password-protected Funnel route; worker APIs must never be forwarded by that
public HTTP route.

The gateway forwards only canonical worker/job UUID paths, fixed actions and
bounded bodies. It rejects caller/session-control/sample-upload/admin routes,
URL queries/escapes, transfer-encoding, ambiguous authorization/framing and
redirect responses. The upstream controller authenticates every worker request.
No browser bridge forwards worker routes. Gateway mode is trusted bootstrap
configuration, not a caller request field.

`scripts/lab/configure_worker_ingress.sh` is a dormant owner-only candidate for
private TCP Serve port 8793. It requires an exact reviewed source SHA plus an
explicit ACL-review assertion and a generated overlay. It is called from the
main workflow only when the new `analysis_worker_mode` input is explicitly
`static`, `fixture`, or `both`, on top of the existing reviewed analysis gate.
Its default is `none`. It does not alter port 443, enable Funnel on 8793 or
configure ACLs. The separately gated main step may then start the requested
trusted allocators. Tailscale version/CLI behavior, backend forwarding and actual reachability
are **not proven**. If private TCP forwarding is unsupported, fail closed; do not
publish the controller or add a broad fallback proxy.

## Narrow tailnet ACL intent

Merge reviewed equivalent policy into the owner's existing tailnet policy; do
not replace it with a broad example or delete existing account policy. Suggested
independent tags:

- `tag:artex-controller`: only the trusted controller sidecar.
- `tag:artex-static-worker`: only ephemeral static runners, minted by a dedicated
  OAuth client authorized to own only this tag.
- `tag:artex-fixture-worker`: only ephemeral harmless Android runners, minted by
  a separate OAuth client authorized to own only this tag.

Allow static/fixture worker tags to the controller tag on **TCP 8793 only**.
Do not grant them access to public UI TCP 443/8787, other workers, SSH, databases,
Drive paths, other tailnet nodes, subnet routers or exit nodes. Review existing
wildcard/default-allow grants: adding a narrow allow does not revoke a broad
existing allow. Keep workers ephemeral and `accept-routes`/exit-node use off.

Network ACLs cannot distinguish HTTP route families behind the same destination
port. Independent expiring session/job tokens and the gateway route filter are
therefore still required. A worker's scoped token must not authenticate as a
caller, another worker, or another tool job. The gateway does not claim to protect
the host from its own trusted Docker operator.

## Separate static allocation prerequisites

`static_scheduler.py` uses a private exact-schema policy file containing:

- `version`: 1; `enabled`: explicitly true.
- `repository`, `ref`: fixed selected repository and reviewed branch/tag.
- `expected_sha`: exact reviewed 40-character commit.
- `image_ref`: independently approved `ghcr.io/...@sha256:...` immutable image.
- `worker_ttl_seconds`: explicit bounded credential lifetime.

There is no generated enabled example with a guessed digest/SHA. The owner must
provide real reviewed identities after future authorized verification. The
allocator is a trusted host process, not an MCP tool. Its main-workflow
startup requires the explicit non-default worker-mode input, reviewed ingress
SHA/ACL assertions and independent child-workflow gates. Run either this remote allocator **or** the local
trusted supplemental toolbox consumer for a queue; SQLite claim/reservation
state prevents both from taking the same queued job, but there is no reason to
grant both authorities by default.

The new dispatch-only `lab-allocated-static.yml` additionally requires:

- `ARTEX_ALLOCATED_STATIC_ENABLED` explicitly true.
- `ARTEX_STATIC_TOOLBOX_IMAGE` equal to the approved immutable image input.
- Owner actor, explicit static-only confirmation and expected source SHA.
- Dedicated `TS_STATIC_OAUTH_CLIENT_ID`, `TS_STATIC_OAUTH_CLIENT_SECRET`, and
  `ARTEX_ALLOCATED_STATIC_TAG` with the narrow policy above.
- Independent `ARTEX_STATIC_WORKER_DERIVATION_KEY`, matching only the static
  allocator's private master; the old fixture master is not a substitute.
- A private `ARTEX_ALLOCATED_CONTROLLER_ORIGIN` with the approved encrypted
  tailnet address and worker port. Its value must never be printed in logs.
- A pre-published approved parser image linked to this repository. The static
  worker workflow uses its own short-lived `packages: read` GitHub token solely
  for image pull, then removes the private Docker login configuration before
  sample ingress. This is not the controller PAT or a parser credential. Package
  linkage/access and pull behavior remain unverified.

Image fetch precedes sample ingress. The actual runner's resource probe is
performed inside the worker entry point before requesting sample bytes. Each
sample chunk and final payload hash/length is checked. The parser is restricted
to one fixed tool under no-network/read-only/container resource boundaries.
These are source-level controls, **not a demonstrated malware containment proof**.

## Uncertainty, cancellation and restore

Dispatch is reserved durably before POST. Lost responses become `uncertain`; no
automatic redispatch creates another runner. Reconciliation correlates owner,
workflow, exact source SHA, dispatch event and opaque job title. Its bounded
recent-run search may miss old runs; missing is never treated as permission to
repeat a dispatch. Duplicate matches require operator reconciliation.

Cancellation requests retain durable uncertainty and never claim immediate
cleanup. Worker heartbeats stop payload ingress/parser output after cancellation
or transport loss. A final report received before the first heartbeat is still
accepted only under the matching reserved job and image policy. Remote run exit
without a terminal accepted report leaves an ambiguous/failed outcome, not an
invented result. The hosted runner's cleanup and job timeout are independent
last-resort lifecycle mechanisms, not proof of secure erase or guest cleanup.

Encrypted restore revokes worker keys, clears service liveness, blocks prior
allocations and preserves ambiguous in-flight work. Restored state does not
provision fresh workers or reuse old worker tokens. Main full snapshots remain
the default persistence format; incremental snapshots are still standalone.

## New opt-in main-workflow plumbing (not activated)

`analysis_worker_mode` defaults to `none`; `analysis_static_plan_tools` defaults
to false. The optional worker step comes after normal UI Tailscale startup.
`prepare_analysis_allocators.py` materializes fixed current-repository/ref/source
policies and owner-only PAT/master files under the root-owned runtime parent.
The PAT remains the controller workflow's Actions secret, not an ARTEX/guest
credential. It is never copied into container mounts or public artifacts.

`start_host_service.py` launches only fixed copied daemon files with numeric UID
10002, no inherited supplementary groups, a clean environment and private logs.
Only the static base consumer receives the Docker group; allocators do not.
`stop_host_service.py` uses pinned Linux pidfds and fixed command/UID identity
before signalling. A forced stop is reported as incomplete, not graceful cleanup.

Final teardown stops controller/consumers/allocators, commits credential
revocation separately, then `quiesce_analysis.py` records cancellation/ambiguity
and makes once-only cancellation requests for already-correlated remote run IDs.
An unknown run ID, rejected/uncertain cancellation or failed stop preserves a
non-success teardown status and the private local state until runner disposal.
A cancellation acceptance is not proof of remote exit or secure erase.

The fixture workflow now requires independent `TS_FIXTURE_OAUTH_CLIENT_ID` and
`TS_FIXTURE_OAUTH_CLIENT_SECRET`, not the controller UI's broad OAuth identity.
Both worker workflows explicitly decline accepted routes/DNS changes. These
secret names, ACLs, action input support and ingress CLI behavior are source-only
candidates; no repository variable/secret or live tailnet policy was changed.

For the dormant raw private TCP Serve candidate, use the encrypted tailnet's
literal CGNAT HTTP origin on port 8793. Raw TCP forwarding does not itself add
TLS certificates; an HTTPS origin requires a separately reviewed actual TLS
termination path and must not be assumed to work. Public Funnel remains separate.

## Tooling publication is not activation

The dormant manual `lab-publish-toolbox.yml` requires explicit build confirmation,
owner actor, exact reviewed source gate and an independently approved digest-pinned
Python base. It has no push/PR/scheduled trigger and has not been run. Its
short-lived package-write token is limited to tooling publication; no sample,
Drive configuration, controller PAT or derivation master belongs in that job.
Publishing does not change a worker image variable, ACL, agent binding or enabled
profile. Dependency/licence/supply-chain and actual containment review are still
necessary before independently approving an immutable worker image digest.
