# Lab implementation — first increment

## Implemented, not deployed

- `scripts/lab/broker.py`: authenticated internal HTTP API, fixed preflight workflow
  allowlist, fixed main ref, opaque UUID4 identifiers, private token-file validation,
  SQLite idempotency ledger and a conservative dispatch safety rate.
- `scripts/lab/preflight.py`: standard-library Linux/Windows machine measurement,
  actual KVM VM creation probe, and per-machine profile requirements.
- `.github/workflows/lab-preflight.yml`: owner/main manual dispatch only, pinned
  checkout, read-only token, no artifacts/caches/secrets/sample execution.
- `scripts/lab/test_lab.py`: automated unit and local HTTP tests. GitHub dispatch
  is mocked; these tests do not consume real tokens or hosted compute.
- Python CI includes the new tests.

The 20-dispatch/hour initial safety rate is a bootstrap protection, not the final
concurrency scheduler or a limit on guest tool calls. It is operator configurable.

## API (internal only)

Authenticate using `Authorization: Bearer <independent broker caller token>`.
This token is NOT the GitHub PAT. Do not print real tokens in shell commands/logs.

- `GET /v1/capabilities`: honestly reports preflight only; live transport and sample
  execution are false.
- `POST /v1/sessions`: JSON with exactly `session_id` (random canonical UUID4) and
  `profile` (`windows-preflight` or `android-preflight`). Returns ledger state.
- `GET /v1/sessions/<UUID4>`: reads local dispatch state, NOT remote lab readiness.

States: dispatching, dispatched, rejected, uncertain. A GitHub 204 means the dispatch
was accepted, not that the runner started or requirements passed. Correlation with
GitHub run IDs, actual remote job status, cancellation, slot scheduling and live
RPC are subsequent work. Do not mistake this ledger for a completed job broker.
Timeout/crash cases stay uncertain to prevent duplicate execution; operator/run
correlation must reconcile them before retry.

## Intended deployment boundary

The trusted controller workflow injects its GitHub Secret only into a separate,
non-root broker container through an owner-only file or private memory. Agent and
broker must not share PID namespace, credential mounts, Docker socket, or host
administration access. No production Compose service is enabled in this increment:
container isolation and egress tests must precede rollout. Bind the API to a private
service network, never Funnel/public ingress. The Python stdlib HTTP server is an
initial internal prototype, not a hardened public internet application server.

The CLI accepts --policy, --pat-file, --caller-token-file and --state-dir paths;
--bind defaults to loopback and --port to 8791. The process rejects world/group
readable secret files and state directories. Create a random caller token of at
least 32 characters, independent of the PAT. Runtime files must stay outside Git.
No credential is requested in chat.

For the future separate lab repository, copy the reviewed preflight workflow and
probe script together to its main branch. The example policy has placeholders;
there is no configured account/repository and no automatic dispatch yet.

## Validation

Run:

    python3 -m unittest discover -s scripts/lab -p 'test_*.py' -v

Initial local result: 19 tests pass. Python compilation passes. The local machine
probe correctly rejects this development sandbox for inadequate CPU/RAM and absent
KVM. That is not a GitHub-hosted runner result. Windows ctypes memory probing and
actual hosted Windows/Android preflight still require remote validation.

## Next gates

1. Review full publication risks, historical logs/artifacts/image layers and GitHub
   settings; prior limited secret screening is not a complete security audit.
2. Confirm dedicated lab repository name and create/configure it with appropriate
   GitHub authorization; never silently substitute another account or repository.
3. Owner stores the selected-repository PAT in Actions Secrets (not chat).
4. Isolate broker in an optional Compose deployment, test PAT non-disclosure and
   negative access paths, then enable trusted injection.
5. Run harmless Windows/Android hosted probes and capture actual job status privately.
6. Implement authenticated private live RPC and encrypted transfer before sample use.
7. Prove Android/Windows guest containment and licensing/hosting-policy gates, then
   integrate the analysis agent. No unknown-file/native-runner fallback.

Existing live ARTEX sessions, Funnel settings and Drive snapshots are untouched.

## Second increment — live fixture and deployment foundation

Implemented (not enabled in the main deployment):

- `worker.py` / `rpc.py` / `transport.py`: private authenticated, session-bound
  fixture RPC, operation expiry and idempotency, atomic macro operations, event
  cursors, hash-verified resumable chunks, private spools and bounded HTTP workers.
  No shell/debugger/arbitrary sample execution adapter exists yet.
- Broker remote correlation/refresh and cancellation of owned preflight runs only.
  The public workflow run name contains only an opaque UUID4. The latest 100 runs
  are searched; old/ambiguous cases require reconciliation rather than redispatch.
- Agent-facing `client.py` + stdio `mcp_server.py`: capabilities/start/status/cancel
  for harmless preflights, no PAT in the client. Main image includes these scripts
  after its next successful build; no MCP registration is silently performed.
- Optional `docker-compose.lab.yml`, private runtime secret preparation and control
  image publication definition. The standard workflow does not load the overlay.
- `LAB_SETUP.md` documents exact ownership, scope and remaining owner actions.

### Actual hosted results

- Android machine preflight: run 47550467143, successful.
- Windows machine preflight: run 47550468908, successful.
- Foundation run 47551109387: all three jobs successful:
  - Actual Docker broker/worker/agent-like containers: authenticated fixture RPC,
    chunked file roundtrip and private credential mount separation.
  - Actual Android emulator: built harmless offline APK, installed/launched it,
    clicked its UI, checked the resulting UI/log state, captured a real PNG and
    verified same-emulator snapshot reset removed the installed fixture.
  - Native Windows: compiled/ran the harmless C# EXE and verified file and HKCU
    registry observations, then removed the test registry key.
- First foundation run 47550955779 intentionally remains visible as a failed
  historical run: container-client test incorrectly matched PATH as a PAT variable.
  Corrected assertion and rerun passed; no credential was exposed.

Further strengthening on the latest commit (pending its own hosted rerun): actual
container restart/crash-state recovery, optional Compose validation, Android adb
root capability and verified ADB file roundtrip. Do not inherit an older commit's
pass for changed code.

### Local validation and remaining gates

59 local lab tests pass, including stdio MCP → authenticated broker integration,
remote correlation/cancel policy, transfer integrity/replay checks and secret-file
bootstrap tests. Four public-workflow security checks and Numes config checks pass.

A deliberate 30-minute fake-GitHub dispatch-ledger endurance test runs separately;
final counts/results are recorded when complete. It started against the earlier
ledger implementation and does not prove all later MCP/remote-status changes have
undergone a 30-minute soak. Fast regression tests cover the current changes.

A broader detect-secrets 1.5.0 scan with network verification DISABLED screened
1,570 tracked files and reported 281 candidates, largely fixtures, placeholders,
localization strings and dynamic secret-variable names. Initial production-code
structure review found expected examples/dynamic references. This is NOT a claim
that all 281 candidates, full Git history, public logs or image layers are cleared.
The raw baseline stays in ignored local state, not public Git/artifacts.

GitHub denied integration access (403) to create the separate lab repository,
list Actions Secrets, and inspect/configure requested security settings. No new
repository, PAT or tailnet authorization was created. Owner setup remains required.
Windows guest licensing, unknown-file containment, private cross-runner transport,
continuous encrypted Drive evidence persistence, GUI streaming and full autonomous
analysis-agent activation remain incomplete. Ordinary known fixture execution is
not a substitute for those gates.
