# Lab foundation setup and operational boundary

This is a staged implementation, not a ready-to-detonate malware service. The former lab plan is retained for history at [history/ARTEX_LAB_PLAN_2026-12-14.md](history/ARTEX_LAB_PLAN_2026-12-14.md); the active [`ARTEX_LAB_PLAN.md`](ARTEX_LAB_PLAN.md) path is a supersession notice. For current lab scope and status, read `security/LAB_IMPLEMENTATION_STATUS.md` and the dated runtime progress reports. Hermes architecture is tracked separately in [ARTEX_HERMES_INTEGRATION_PLAN.md](ARTEX_HERMES_INTEGRATION_PLAN.md).

## What can run today

- Harmless Windows/Android machine preflights from the main branch.
- Harmless Android emulator fixture: install, launch, interact, observe and reset.
- Harmless native Windows EXE fixture: compile, execute, observe file/registry.
- Isolated broker/fixture-worker container proof with dummy credentials.
- Narrow stdio MCP preflight client, after a broker is deliberately configured.

No user sample execution, Tailscale lab join, GUI streaming viewer, automatic Drive
evidence persistence or Windows malware guest is enabled by these additions.

## Repository bootstrap and saved credential — completed

The public lab repository is **`sgpt1906-ui/Artex-Lab`**. Its owner installed the
reviewed harmless preflight workflow on main. The replacement fine-grained PAT is
saved as controller Actions Secret `ARTEX_LAB_PAT`; no token value is needed in chat
or an agent configuration. Secrets cannot be read back through an API.

Actual cross-repository dispatch and correlated successful Android/Windows
completion were verified by controller run **47559761070**. See
`LAB_DISPATCH_VERIFIED.md`. This establishes Actions-write for these fixed probes,
not repository-content editing, general execution or live transport readiness.

For future credential rotation, select only Artex-Lab with expiring Actions
read/write plus required metadata; do not add content/workflow editing merely to
dispatch an already-installed workflow. Save the replacement under the same Secret.

Remaining owner-controlled infrastructure prerequisites:

1. Review protected-main/review rules, secret scanning/push protection and Actions
   contributor approvals as available. These settings have not been verified here.
2. Configure lab-specific Tailscale workload federation/ACLs (or equivalent private
   authenticated transport). Existing personal-tailnet access is not assumed safe
   for lab guests. No guest is silently joined to it.
3. Complete container image publication/digest/CVE review and persistent broker
   ledger recovery before enabling the optional live-session overlay.

## Optional broker overlay — not enabled in the main workflow

`docker-compose.lab.yml` extends the current deployment with a dedicated broker:
non-root UID 10002, read-only root, no capabilities, no published ports, bounded
resources, internal caller network and separate egress network. The existing
application gets only its caller key and a fixed client configuration.

The trusted host workflow can inject ARTEX_LAB_PAT into a single bootstrap step.
Run `scripts/lab/prepare_secrets.py` on the TRUSTED HOST with root privileges to set
UID ownership, never inside the agent. Pass secret directory and state directory
paths as arguments; pass the token only via that step's environment. Do not enable
shell tracing or echo environment variables. The bootstrap pops its environment
copy, refuses symlink paths and existing secret directories, and creates distinct
owner-only PAT/caller files. This does not promise memory erasure or protection
against the trusted host administrator.

Required overlay variables (paths only, no token values):

- ARTEX_LAB_SECRET_DIR: fresh private host runtime directory, outside source/build context.
- ARTEX_LAB_STATE_DIR: private UID-10002 state directory; include ledger persistence
  in the trusted snapshot design before production. No token files in snapshots.
- ARTEX_LAB_POLICY: operator-reviewed fixed-repository policy copied from
  `config/lab-broker.example.json`, never agent-writable.
- ARTEX_LAB_CLIENT_CONFIG: reviewed `config/lab-client.example.json` copy.
- ARTEX_LAB_CONTROL_IMAGE: approved published control image, preferably by digest.

The default workflow does not load this overlay, inject a PAT or register an MCP
server automatically. Fail-closed opt-in prevents partial configuration from
breaking current sessions. Container base digest/CVE review remains a production gate.

## ARTEX MCP registration after the broker is ready

The main image includes `/app/lab/client.py` and `/app/lab/mcp_server.py` after its
next successful image build. Configure a stdio MCP entry through authenticated
System → MCP:

- Name: `lab_preflight`
- Command: `python3`
- Args: `["-B", "/app/lab/mcp_server.py", "--config", "/run/lab/client.json"]`
- Env: empty (no PAT or Drive key)

Only four tools exist initially: lab_capabilities, lab_preflight_start,
lab_preflight_status and lab_preflight_cancel. They do NOT create an execution lab.
A future dedicated analysis agent must use capability reports rather than assume
that all final-plan features are active. Do not give it deployment control.

## Dispatch status and cancellation

The local SQLite state distinguishes acceptance from readiness. Refresh correlates
an opaque UUID4 with the workflow's fixed `Lab preflight <UUID4>` run name, main
branch and workflow_dispatch event. Conflicts are rejected; only a correlated run
can be cancelled. Initially the latest 100 runs are searched; an older missing run
needs operator reconciliation, not automatic redispatch. A cancellation request
is not confirmation of termination. Remote status/conclusion are allowlisted.

## Private live fixture protocol

`worker.py` exposes a private authenticated `/v1/rpc` with session/operation IDs,
request expiry, atomic fixture batches, cursor-based event reads and verified
chunked transfer. No shell, debugger or arbitrary command handler exists yet.
Operation responses are durable and replayable; operations.get reconciles an old
operation without rerunning it. Spools are bound to one session and have explicit
bootstrap storage limits. These are prototype operational bounds, not the final
policy for user samples. Plain HTTP is acceptable only inside the tested private
transport boundary; it is not internet-safe by itself.

## Local and hosted tests

    python3 -m unittest discover -s scripts/lab -p 'test_*.py' -v

The `lab-foundation.yml` workflow tests actual Docker isolation plus harmless native
Windows and Android behavior. All fixtures are repository-owned; no arbitrary URL,
file path, APK or EXE input is accepted. No private sample data goes to artifacts.
The 30-minute soak uses fake GitHub calls and validates dispatch durability only;
it does not consume tokens or create thousands of GitHub jobs.
