# Lab foundation setup and operational boundary

This is a staged implementation, not a ready-to-detonate malware service. See
`ARTEX_LAB_PLAN.md` and `security/LAB_IMPLEMENTATION_STATUS.md` for status.

## What can run today

- Harmless Windows/Android machine preflights from the main branch.
- Harmless Android emulator fixture: install, launch, interact, observe and reset.
- Harmless native Windows EXE fixture: compile, execute, observe file/registry.
- Isolated broker/fixture-worker container proof with dummy credentials.
- Narrow stdio MCP preflight client, after a broker is deliberately configured.

No user sample execution, Tailscale lab join, GUI streaming viewer, automatic Drive
evidence persistence or Windows malware guest is enabled by these additions.

## One-time owner setup (blocked for the current integration)

GitHub returned `Resource not accessible by integration` for repository creation,
Actions Secrets access and security settings. No repository or token was silently
substituted. Owner action is required:

1. Create the public `sgpt1906-ui/own_artex-labs` repository, if retaining the planned
   separate-repository architecture. Do not upload samples or private results.
2. The reviewed preflight workflow and its probe must exist on that repo's main
   branch before dispatch. Its first content deployment is a separate reviewed step.
3. Create an expiring fine-grained PAT selecting only that repo with Actions write
   (and required metadata). Do not grant workflow-file editing or general repo write.
4. Save it as `ARTEX_LAB_PAT` in the controller repository's Actions Secrets. Never
   paste it into chat. Secrets cannot be read back through an API.
5. Apply protected-main/review rules, secret scanning/push protection and Actions
   contributor approvals as available. The integration cannot configure these.
6. Configure Tailscale workload federation/ACLs for the future broker-only private
   lab network. Existing personal-tailnet access is not assumed safe for lab guests.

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
