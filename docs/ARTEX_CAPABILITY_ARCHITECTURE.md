# Better ARTEX: capability-first architecture

## Product objective

An agentic cybersecurity assistant for authorized red-team work: understand a
scope, plan, discover capabilities, acquire missing tools where permitted,
delegate execution, interpret evidence, and report reproducible findings. The
binary/mobile lab is one execution backend, not the product's defining workflow.
No finite image can contain every tool or guarantee expert-level autonomy.

## Execution path

User scope/objective → ARTEX orchestration/planner → shell-capable worker →
built-in tools / deferred MCP / task-local acquired tools / remote lab workers →
evidence and findings → report and resumable state.

- Existing agent sessions govern shell/tool permissions; orchestration does not
  gain unrestricted shell execution by loading a skill.
- Existing SearchExtraTools/ExecuteExtraTool provides deferred MCP discovery.
- `skills/tool-acquisition/SKILL.md` supplies the missing-tool decision path.
  Existing bootstrap binds self-contained skills to pentest/planner/worker when
  owner-requested Numes configuration is applied. It does not silently replace
  owner prompts or enable every external MCP server.
- Tool packages belong in task workspaces. Privileged or unsupported tools need
  a provisioned execution backend; installation is not magically guaranteed.
- The control plane retains provider/storage/repository/network authority.
  Payloads and downloaded tool processes must not receive those credentials.
- Task scope, budgets, evidence provenance and stable action IDs remain required.

## Four Numes keys

Configure GitHub Actions secrets `NUMES_API_KEY_1` through `NUMES_API_KEY_4`.
Do not put keys in chat, source, workflow inputs or examples. Legacy
`NUMES_API_KEY` remains a slot-1 fallback. Re-run bootstrap with owner-requested
Numes configuration application when ready; it upserts stable profile names.
Keys are bootstrap-only, not passed to payload workers. Duplicate slot keys are
rejected rather than presented as independent capacity. Missing slots are skipped.

The first configured slot becomes active; other profiles use the existing LLM
pool's pre-output failover/cooldown behavior. Four keys do not imply four times
the rate limit: provider/account-wide limits still apply, and the active profile
normally heads the chain. Four worker slots are configured separately from key
selection. No mid-stream or uncertain tool-action replay is introduced.

The existing template uses `deepseek/deepseek-v4.1-flash:free` at
`https://api.numes.ai/api/v1`. This identifier, context size and rate limits have
not been newly validated against the provider. Confirm them before live use.
Profiles/keys already stored but omitted from later bootstrap are not deleted
automatically; disable obsolete profiles explicitly in LLM settings.

## Current status and validation freeze

This structure reuses ARTEX's agent, pool, shell, skills, MCP and evidence layers.
New multi-key bootstrap and acquisition guidance are implemented source, not a
claim of a verified autonomous cybersecurity expert. Actual runtime install
capability, broad tool coverage, and full autonomous investigations remain
unverified. Per owner instruction, no tests or deployments of integration/capability changes
are permitted. The explicit session-repair exception covers only access/storage
fixes and synthetic persistence cases; see `OWN_ARTEX_SETUP.md`. Reading existing
process/workflow status is permitted.

Original upstream is `BaaRai/ARTEX` (the Go module path is historical). Review
upstream changes before integrating; no automatic upstream merge is performed.

## Functional acquisition structure (source-only, validation frozen)

The new CLI at `scripts/tools/artex_toolbox.py` implements catalog, inventory,
plan, install and status. The canonical catalog is
`server/capabilities/catalog.json`, embedded in the authenticated
`GET /api/capabilities` endpoint and copied beside the packaged CLI. The page at
`/capabilities` distinguishes discovery definitions from observed task readiness.
There is deliberately no server-side install endpoint.

The Auto agent gets a bounded read-only `capability_catalog` tool. Shell-capable
sessions receive additive capability guidance without replacing owner prompts.
The existing missing-executable diagnostic now directs authorized acquisition or
an available alternative instead of permanently stopping at a missing binary.

Installation backends:

- PyPI exact-version task-local virtual environments (wheel-only by default;
  source build explicitly recorded). pip's resolution report is retained.
- npm exact-version task-local packages (lifecycle scripts disabled by default;
  opting in is recorded). npm's generated lock records the dependency resolution.
- Go exact-version commands into a task-local GOBIN, when a toolchain is available.
- GitHub release assets with a required SHA-256 and optional single archive
  member extraction. Redirects are constrained before following them; links and
  unrelated archive contents are not unpacked into the workspace.

The manager records durable intent before mutation. Duplicate install IDs return
existing state; failed/interrupted operations are not silently replayed. A
receipt contains executable paths/hashes and is labelled installed-not-executed.
Status can compare files without executing them. Neither installation nor this
page launches help/version commands, scans or runtime smoke checks. A top-level
version pin alone does not lock every transitive dependency or authenticate a
publisher. Release digests must come from an independently inspected source.

The CLI runs with the task shell's existing identity/process group and clean
installer environment. It has no infrastructure secrets, root elevation, Docker
socket or policy-bypass channel. Existing network approvals still apply. Registry
access and optional source-build dependencies may require operator provisioning;
plan output lists expected registry hosts, not a promise of connectivity. The
full image and task worker Dockerfiles package the CLI; the minimal worker gains
Python virtual-environment support, not arbitrary system packages.

None of the acquisition, capability inventory, intent/UI or integration changes
has been built, linted, syntax-checked, unit-tested, deployed or functionally
verified at owner direction. The separate session-repair checks do not establish
readiness of those application changes. A deployed
pre-integration session does not acquire these source changes automatically.

### Optional four-key role distribution

`numes_role_keys=true` plus `apply_numes_config=true` and all four credential
slots explicitly binds Auto→1, Planner→2, Worker→3 and Pentest→4. This is an
owner opt-in because it changes saved role bindings. Main-agent/triage/global
paths keep the active primary profile. A later false value leaves saved bindings
unchanged; unbind them explicitly in Agent settings to undo this policy. Existing
pool-bound fallback remains controlled by `llm_pool_bind_fallback`.

This is distribution across roles, **not per-request four-way round robin** or
four independent worker keys. Multiple worker intents may share slot 3 and
account-wide rate limits still apply. The default, without the opt-in, preserves
existing role bindings and uses primary-first pooled failover.

Optional repository variables `NUMES_MODEL`, `NUMES_CONTEXT_WINDOW_K`,
`NUMES_MAX_TOKENS`, `NUMES_RATE_PER_SECOND`, and `NUMES_RATE_PER_MINUTE` let the
owner supply verified provider metadata without editing source. Empty values
retain the existing template; these values have not been live-validated. Do not
set guessed limits or treat separate keys as permission to exceed account quotas.

### Configuration inventory

`capability_inventory` (Auto-bound, read-only) and authenticated
`GET /api/capabilities/inventory` expose selected agent bindings, skill names and
MCP metadata. Safe-column SQL avoids loading custom execution specs, encrypted
MCP environments, provider keys, URLs or connection error bodies into discovery
output. Neither path connects a server, executes a process or enables disabled
tools. The workbench's explicit Read configuration button shows this snapshot;
it does not continuously probe services. Runtime tool assembly and skill-gated
MCP visibility remain more specific than metadata alone.

The acquisition CLI refuses root/control-plane execution. Registry reads are
bounded, private-owner-only, regular-file-only and no-follow at the final file;
plans are revalidated before installation. Workspace paths must remain stable
across resumes; switching from `/app/data/tasks/...` to `/workspace` requires an
explicitly reconciled new plan, not a silent receipt/path rewrite. Root-only
system package installation is intentionally a separate provisioning concern.
The curated source URL is a provenance hint: syntactic GitHub URL validation does
not certify an arbitrary repository's publisher identity.

### Planning-to-execution handoff

Auto, task steering and planner prompts now add a bounded delegation contract:
objective/question, scope, backend, prerequisites, expected observable result,
evidence location and stopping condition. Owner prompt bodies remain intact.
Blocked acquisition becomes a specific capability gap and an alternate plan,
not an automatic re-dispatch loop. The target exploitation `record_capability`
ledger is deliberately separate from tool installation receipts.

Task acquisition preserves ARTEX's literal public `artex-pace` proxy marker, not
arbitrary authenticated proxy credentials. A bounded public CA bundle is copied
to the install directory and used by pip/npm/Go/release TLS verification; private
keys are rejected and verification is never disabled. Go checksum queries still
need `sum.golang.org` allowed by the task/deployment network policy; this source
change does not silently enlarge a running task's allowlist. SOCKS-only transports
may need separately provisioned runtime support and are not universal backend
compatibility. These changes have not been executed or checked during the freeze.


### Restore must not hide newly bundled skills

The session workflow stages the trusted branch skill tree before restoring Drive
state, then imports only entirely missing skill directories. This addresses the
host `./skills:/app/skills` mount hiding new image-bundled skills on resumed
sessions. Existing owner skill names/content, including locally modified upstream
skills, are preserved; no agent binding is changed by the importer. Updated files
inside an existing skill still require explicit owner reconciliation rather than
a silent overwrite. The importer rejects symlinks/special files in new bundled
skills and bounds per-skill size/file count. It copies source only and never
executes a skill or contacts a service. It has not been run under the phase-3
freeze. General deployments outside this workflow need their own equivalent
non-overwriting seed/migration procedure.

Inventory metadata queries now have a five-second context deadline, safe-column
agent lookup, SQL-side binding membership, and explicit truncation for tool,
skill and MCP lists. Responses include an observation timestamp; they are not a
transactional snapshot of live tool assembly. No credentials/decrypted execution
records are loaded. Acquisition plans carry one shared 30–600 second budget
across commands/download/extraction; task deadlines remain the enclosing bound.

Release archive import now bounds ZIP central-directory allocation before opening
it, rejects ZIP64/multi-disk or oversized directories, and streams TAR headers
with entry-count, declared-data and time budgets. Only one exact selected regular
member is copied, never arbitrary archive paths. Large/nonstandard official
bundles may need operator provisioning. Registry subdirectories must also remain
private/task-owned. Python resolution reports and npm lockfiles are linked by
path/digest in successful receipts; they do not imply a fully pinned dependency
graph or functional readiness. No acquisition checks were run for these edits.

Task inventory caps receipt enumeration before sorting and reports unreadable or
additional receipts rather than implying the returned subset is complete. An
installer command is not started after its shared budget has expired. These are
source-review fixes, not runtime-validated guarantees.


Acquisition receipts now bind their workspace and retain executor UID, observed
OS/machine metadata, and safe acquisition-error reasons so a resumed worker can
explain a blocked prerequisite without replaying the install. These fields do
not attest process isolation or executable architecture compatibility. Private
installer stderr and credential-bearing provider responses are not serialized.


The sanitized installer environment retains only the validated numeric
`ARTEX_EXEC_TASK` cancellation marker in addition to explicit runtime/egress
variables; no blanket `ARTEX_*` forwarding is used. TAR release limits also apply
to PAX/GNU extension headers before their bodies are consumed. These source
changes were reviewed without executing acquisition code.
