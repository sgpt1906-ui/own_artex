# Better ARTEX — operating model and delivery boundary

## The goal

ARTEX should act as an agentic cybersecurity practitioner for authorized work,
not as a single scanner or binary-analysis application. Its job is to translate
an objective into hypotheses, select or acquire suitable capabilities, execute
within the engagement's authority, interpret observations, and produce defensible
findings. More tools do not by themselves establish expert judgement or complete
an engagement.

## One coherent workflow

1. **Intake:** identify authorized assets, exclusions, objectives, access accounts,
   active/passive restrictions, rate limits, budget and required deliverables.
   Never borrow the application's provider/cloud/repository credentials as target
   assessment credentials.
2. **Plan:** use the existing goal/intent graphs. Split bounded intents so a
   worker knows what evidence would answer the question, not just which scanner
   to launch. Include alternative paths for unavailable capabilities.
3. **Discover:** Auto can read `capability_inventory` for saved bindings and
   `capability_catalog` for candidate utilities. Workers use skills and deferred
   MCP schemas, then inspect the actual task execution environment. Disabled
   tools are not silently enabled; configured does not mean connected.
4. **Acquire if needed:** select an official maintained source and exact version.
   The task-local toolbox supports Python, npm, Go and digest-pinned release
   executables. The curated catalog is a starting point, not an exclusive set:
   another appropriate package can be explicitly planned. Prefer existing tools
   when suitable. Installation needs the task's authorized egress path.
5. **Execute:** use the already-authorized task shell, browser/MCP integration or
   remote Windows/Android backend appropriate to the intent. Use returned exact
   executable paths. A Linux package installer is not a Windows driver installer,
   a raw-socket privilege grant or a replacement for missing cloud authorization.
6. **Interpret:** treat scanner output as evidence leads, not findings. Correlate
   protocol observations, captured traffic, command output and binary artifacts.
   Record failure or uncertainty rather than inventing results.
7. **Substantiate:** reproduce meaningful behavior only when authorized, retain
   source-linked evidence and stable operation/finding/report IDs, and explain
   impact, limits, reproduction and remediation. Reconcile ambiguous actions
   before retry; reporting completion must not silently rerun payloads.
8. **Resume/close:** checkpoint evidence, report unverified hypotheses and
   capability gaps, stop workers, and preserve ordered final save semantics.

## What the source now supplies

| Requirement | Source path / existing subsystem | Status |
|---|---|---|
| Upstream feature base | Full import delta through `4dc6f33f`, upstream ancestry joined | Integrated, not built/tested after import |
| Agentic investigation loop | Existing Auto, planner, worker, graphs, findings/report tools | Reused; no new autonomous acceptance claim |
| Configured capability discovery | `capability_inventory`, `/api/capabilities/inventory` | New source, metadata-only |
| Candidate utility discovery | `capability_catalog`, canonical JSON catalog | New source; no installed-tool assertion |
| Actual task binary inventory | `artex-toolbox inventory` | New source; paths only, no executable invocation |
| Missing tool acquisition | `artex-toolbox plan/install/status` | New source; task-local, no control-plane install RPC |
| Model tool guidance | Additive shell-session guidance, acquisition skill, missing-binary diagnosis | New source; owner role prompts retained |
| Extensible MCP/skills/custom tools | Existing platform management and deferred schemas | Reused; owner bindings/disabled states retained |
| Four Numes credentials | Four secret slots, stable profiles, pool fallback, optional per-role binding | Implemented source; provider details/limits need owner confirmation |
| Evidence and recovery | Existing traffic/command capture, report/evidence IDs, encrypted Drive lifecycle | Earlier dedicated proofs; not revalidated against imported source |
| Usable control surface | `/capabilities`, links to tasks/tools/MCP/skills/LLM/backend | New source; no browser run during freeze |

## Running session versus integrated branch

The access repair was checked **before** integration: session `47828122064`,
peer `47828221047` SUCCESS. It used revision `f7b2847c`; a fresh private hostname,
application login, analysis render/reload and allocator heartbeat passed. Private
HTTP runs inside encrypted Tailscale transport, not browser TLS. The device still
needs its own permitted tailnet connection. The current URL lives privately in
Drive's `own_artex_state/current-url.txt` and expires when the session stops.

That session has now ended: final upload failed after Drive capacity fell below
one main snapshot. A periodic checkpoint from about 13:30 UTC remains listed;
its full restore has not been reverified. See the confirmed storage blocker in
`OWN_ARTEX_SETUP.md`. Starting another stateful session requires enough free
Drive space; do not treat the old URL as live.

The session does not hot-load later branch commits. Integrated/new capability
source is intentionally **not deployed or tested**. Do not present the running
access-verified instance as evidence that the new installer, inventory UI or
upstream migrations work. Re-running a completed access-verified workflow run
uses its original revision; launching the latest branch selects unvalidated code.
Never run two writers against the same Drive state.

## Real constraints, not unfinished promises hidden as success

- No application can guarantee access to every commercial, proprietary,
  hardware-dependent, privileged or account-bound tool. State the missing
  capability and select an appropriate alternative or request provisioning.
- New acquisition code targets Linux task execution images. Remote Windows and
  Android use their own execution contracts; a generic Linux install receipt
  does not imply tool availability on those guests.
- Exact top-level versions and executable digests do not fully pin transitive
  dependency graphs or establish independent publisher trust. Python resolution
  reports/npm lockfiles and release hashes supply provenance, not absolute safety.
- Four keys are not four independent provider quotas. Default pool behavior is
  primary-first failover; the explicit role option distributes roles, not worker
  requests across four peers. Model/context/rate metadata must be genuine.
- A package-install process can run third-party build/lifecycle code only with
  the corresponding explicit plan opt-in. Disposable execution is not malware
  isolation. Direct installer timeout is not a descendant-cleanup attestation;
  task-wide termination belongs to the existing execution backend.
- No tests/builds/lint/runtime verification of the integrated/new source have
  been run per owner direction. The architecture is implemented source, not a
  validated claim of a fully autonomous cybersecurity expert.

## Persisted intent handoff

`add_intent` now accepts an optional `execution_requirements` object, in single
and batch items, with a backend hint, up to 16 tooling prerequisites, expected
evidence and a fallback. It lives in the normal intent JSON and is returned by
`get_intent_context`, so worker resume does not depend on a lost prose plan.
Example (planning metadata only, not an instruction to execute now):

```json
{
  "summary": "Review the authorized application's authentication boundary",
  "execution_requirements": {
    "backend": "task-shell",
    "capabilities": ["HTTP inspection", "task-local scripting"],
    "evidence_expectation": "Retain exact task-scoped request/response references and distinguish observations from hypotheses",
    "fallback": "Use an already authorized browser/MCP path; otherwise report the missing execution capability"
  }
}
```

Backend hints do not allocate workers or grant scope/privileges. This is a
bounded planning contract, not a new scheduler or automatic installer. Existing
intents remain valid with the field absent. Startup adds only the missing
optional schema property on an existing system `add_intent` tool; it does not
reset unrelated customized descriptions/defaults or bindings. This implementation
has not been tested or deployed under the phase-2/3 freeze.


The exploration graph's intent detail sheet now renders that handoff as read-only
metadata alongside the original raw node. It escapes text, bounds displayed
fields and does not turn supplied strings into commands, HTML or clickable URLs.
No probe or execution is triggered by opening an intent. Browser/type validation
has not been run under the freeze.
