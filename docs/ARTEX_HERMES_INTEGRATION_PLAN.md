# Integrating NousResearch Hermes into ARTEX

**Status: partial design, snapshot coverage, private-route scaffolding, and unvalidated adapter/state-preparation drafts; not an implementation-complete or deployment-ready integration.** The Hermes state policy is root-owned (`root:root`, directories `0700`, files `0600`); all six state-helper tests and the offline snapshot/restore integration pass with this policy. The standalone MCP adapter's race-enabled tests passed earlier, but the ARTEX server packages have not compiled or passed tests because their Go modules are unavailable in this environment. Image packaging, Hermes Webapp assets, gateway supervision, and runtime security validation have not run. Production startup and the live-session workflow refuse `ARTEX_HERMES_ENABLED=1` until those pieces are packaged.

Reviewed on 2026-12-14 against Hermes `v1.0.4` (tag commit `3158e0779add50282a6fa69e16e4eb2a26a9a623`), the current ARTEX task-worker path, snapshot manager, and Tailscale Serve/Funnel configuration. Existing staged ARTEX changes are not part of this plan's changeset.

## Fixed decisions

- Hermes runs **inside the existing ARTEX app container**. Do not add a Hermes Compose service or grant the app container Docker-socket access.
- Use Hermes's **gateway Webapp** (`hermes webapp` / gateway-served Webapp), not the deprecated standalone `hermes dashboard`.
- The Webapp is private: ARTEX's Tailscale sidecar serves it on **HTTPS port 8443**. Never enable Funnel for 8443 and never publish Hermes's internal port to the host.
- Hermes is approved to run as **root (`0:0`) inside the shared ARTEX app container**. Its persistent state is root-owned with directory mode `0700` and file mode `0600`; there is no dedicated Hermes UID/GID. This is not an OS-level isolation boundary from the ARTEX app process.
- Root-installed command-line tools belong only in ARTEX task workers. Runtime task commands remain UID/GID `10001:10001`; they do not gain root, package-manager access, Linux capabilities, a writable worker root filesystem, or the Docker socket. The authenticated ARTEX runner remains the only task-execution path.
- Persist selected Hermes state under `/app/data/hermes` (`HERMES_HOME`) and selected tool-profile metadata under the same data tree. The existing Drive snapshot pipeline encrypts the complete `data/`, `keys/`, and `skills/` archive with `age` before upload. The age identity and rclone configuration remain outside those roots.

## What exists today

- `docker-compose.deploy.yml` has one `artex` application container, a separately isolated `artex-runner`, and a Tailscale sidecar. The app has a fixed address `172.28.0.20` on `artex_front`; Tailscale is `172.28.0.10`. There is still no Hermes process, Compose service, Webapp listener, or working route; the `ARTEX_HERMES_ENABLED` variable defaults to `0`.
- Draft code now exists in `server/hermes_worker.go` and `cmd/artex-hermes-mcp/`: the root-mux endpoints require a loopback socket peer plus a random per-process bearer capability, runner-required mode, an unfinished numeric ARTEX task, and a pause explicitly made by an operator during the current process. Scope and deny rules are read from ARTEX's database; the command runs only via `artex-runner`. Resume and admission share the scheduler lock and an inflight barrier, and the server context now cancels in-flight runner commands during shutdown. The standalone MCP package compiles and passes `go test -race ./cmd/artex-hermes-mcp`; its initial inherited environment and capability exposure have not been proven inaccessible to Hermes host-terminal/process-inspection surfaces. Server package tests/builds and the new shutdown-cancellation test have not run because required Go modules are unavailable in this environment. No supervisor currently passes the capability; do not enable it.
- `scripts/tailscale-up.sh` still exposes ARTEX on its selected Serve/Funnel route, and reserves HTTPS `8443` for Hermes: it inspects status before mutation, removes only a previously recognized Hermes proxy route (which also clears that route's Funnel permission), and—only when `ARTEX_HERMES_ENABLED=1`—probes the Webapp, configures Serve, and verifies both Serve and Funnel status. The workflow variable defaults to `0` and now rejects `1` before deployment because the runtime is absent. `start.sh` and `cmd/artex` also fail closed on `1`; no live Tailscale route has been validated.
- The ARTEX image is currently based on Python 3.12. Hermes metadata permits Python `>=3.11,<3.15`, but the observed Hermes uv lock environment requires Python `>=3.14`; the supported build/runtime combination has not been demonstrated. The upstream Docker image is based on Debian Trixie, so copying its interpreter or venv into ARTEX's Bookworm image without ABI validation is not a safe shortcut.
- `hermes webapp` enables the gateway Webapp, can build its frontend bundle, and starts/attaches to the gateway. Its default listener is loopback port `9120`; a non-loopback bind requires sign-in. Build the Webapp bundle in the image build and use the prebuilt bundle at runtime; do not make first-run startup depend on Node/pnpm or outbound package downloads.
- The Webapp is single-owner: signed-in users share chats, memory, tools, and terminal capability. Non-loopback sign-in must be configured and tested; tailnet membership alone is not an authentication design.
- ARTEX's ordinary Docker worker exec—including Bash—runs through `artex-exec-wrap` as `10001:10001`. The worker uses a read-only root filesystem, drops all capabilities, and sets `no-new-privileges`. `apt`, `sudo`, or root-only installation from an agent command is not supported.
- `Dockerfile.worker` installs its baked worker toolset as root at image-build time. The main `Dockerfile` also contains a broad app-image toolchain; classify each item as app runtime/browser infrastructure or task-shell tooling before claiming all root-installed tools are confined to task workers. Hermes must not add an app-container package manager or a shell fallback.
- `scripts/snapshot_manager.py` archives `data/`, `keys/`, and `skills/`, then encrypts the bundle with `age`; restore replaces those directories before ARTEX starts. ARTEX startup runs `PrepareExecPrivilege` before opening stores, repairing numeric task/run-directory ownership. Task-archive restoration also explicitly restores executor-group ownership. `scripts/prepare_hermes_state.py` now enforces Hermes `root:root` ownership plus the snapshot manager's `0700` directory/`0600` file policy while refusing links and special files; the Docker image no longer creates a dedicated Hermes UID. `start.sh` invokes the helper only on an attempted enable, then refuses to start because the Hermes runtime is absent. This does not provide Hermes workspace lifecycle, packaging, or restore-time runtime validation.

## Target topology

```text
Browser on the private tailnet
        │ HTTPS :8443 (Tailscale Serve only; no Funnel)
        ▼
Tailscale sidecar ── artex_front ── ARTEX app container
                                      ├─ ARTEX Go server
                                      └─ Hermes gateway Webapp process (root)
                                         HERMES_HOME=/app/data/hermes
                                         state root:root, 0700/0600
                                         internal listener only
                                              │
                                              │ narrow authenticated Runner API
                                              ▼
                                      artex-runner
                                              │
                                  per-task ARTEX worker
                                  UID/GID 10001; read-only rootfs;
                                  root-built pinned tools only
```

The Hermes listener should bind to the ARTEX front-network address `172.28.0.20:9120` (or another explicitly constrained interface), not `0.0.0.0` and not a host-published port. The Tailscale sidecar should proxy `https://<tailnet-node>:8443` to that internal HTTP listener. Confirm the actual Hermes Host/forwarded-header behavior and the 8443 OAuth/cookie callback URL before enabling the route.

## Execution boundary: mandatory before exposing the Webapp

Hermes's default terminal backend is `local`, and its default toolset includes terminal and code-execution capabilities. Running that default in the ARTEX app container would execute commands outside the ARTEX worker boundary. Hermes is approved to run as root in this shared container, so any host-execution or process-inspection surface would have root authority. Root-owned files and private modes protect Hermes state from the unprivileged worker; they do **not** isolate Hermes from ARTEX's app keys, task data, or other root-readable files. Treat this as an explicit residual risk of the approved identity model, not as an OS-level sandbox.

Before the Webapp is enabled:

1. Provide a **runner-backed Hermes execution adapter**. It must send approved command requests to the existing authenticated Runner API and execute them only in a dedicated ARTEX task worker. It must not use the Docker socket, launch a local shell, or silently fall back to local execution.
2. Disable or replace Hermes's local terminal, `execute_code`, and other host-execution paths, including any Webapp host-terminal pane and local file/process tools. Test that no Hermes-exposed action can spawn a host process, inspect `/proc`, read app-only sentinels or ARTEX keys, or reach the runner token directly. Any command that is explicitly authorized must execute only through the Runner API.
3. Keep the runner capability in the narrow trusted adapter and do not expose it to Hermes tool subprocesses or the Webapp's host-execution surfaces. Never forward ARTEX, cloud, DB, age, Tailscale, or provider credentials into the task worker. Root in the shared app container can read server-owned secrets if an execution path is exposed, so environment scrubbing alone is not a sufficient boundary.
4. Keep Hermes state `root:root` with a `0700` home and `0600` files. The ARTEX process and Hermes share root's filesystem authority; the separate ARTEX runner remains the task execution boundary and its workers stay unprivileged.
5. Define the Hermes worker/task lifecycle explicitly: stable workspace identity, deletion/cleanup semantics, idle-worker restart behavior, and restore-time ownership. The ARTEX runner accepts nonnumeric task IDs, but the ARTEX startup permission migration currently visits canonical numeric task IDs only. Add and test an explicit Hermes workspace policy rather than assuming the numeric-task path applies.
6. Keep worker egress deny-by-default. If Hermes needs target access from a task worker, require an explicit operator-controlled scope and pass only validated scope to the Runner API; do not grant general outbound access as a side effect of Webapp availability.

If an adapter cannot be completed, keep Hermes disabled. A “chat-only” Webapp is not a substitute unless all terminal, code-execution, browser, file and MCP paths have been shown not to execute on the app host.

## Worker tool provisioning and state

- The supported installation mechanism for root-only tools is a pinned build of the task-worker image (`Dockerfile.worker`, or an operator-selected `ARTEX_WORKER_IMAGE`). Installation happens in the image build, under root, before the runtime sets `USER 10001:10001`. Worker runtime remains immutable.
- Do not solve tool installation by disabling `ReadonlyRootfs`, adding capabilities, adding a privileged init, mounting the Docker socket, or letting Bash call `apt`/`sudo` on the ARTEX app host.
- A user-requested new root-only tool requires a pinned version, source/checksum verification, licensing review, architecture support, worker-image build, and worker security tests. If that tool is not in the worker image, fail with a clear provisioning message; do not fall back to the app image.
- Snapshot a versioned tool-profile/selection manifest under `data/hermes/tool-state/`. The actual immutable worker image is selected by configuration and is not a snapshot payload. User-installed files that are intentionally workspace state stay under the Hermes worker's `/workspace` and are captured as part of `data/`.

## Build and process model

- Pin the Hermes release and source commit. Build its supported Python runtime and Webapp assets in a dedicated, reproducible build stage; do not rely on the app's Python 3.12 environment merely because package metadata permits it. Select a Python 3.14 build/runtime that is ABI-compatible with the ARTEX runtime base, or move the whole app base only after testing all existing Python packages and native tools.
- Prebuild the gateway Webapp bundle in the image and record the expected artifact/version. Startup must fail closed if the bundle or Hermes executable is absent; no runtime frontend install, `uv sync`, `npm install`, or opportunistic updater.
- Run Hermes as a supervised child of the existing app container entrypoint. Forward SIGTERM, reap it, report readiness, and stop the container if the required Hermes process fails. This adds a process, not a Compose service.
- Bind only the configured internal interface and port. Do not add `ports:` for `9120` or expose it on the host.
- Configure Webapp sign-in for every non-loopback bind. Prefer a setup flow that stores only a password hash/signing secret; never put a plaintext password in the command line or image. Since the Webapp is single-owner, restrict it to the intended ARTEX operator group.

## Persistence and snapshot protection

- Canonical state root: `/app/data/hermes`, backed by ARTEX's existing `./data:/app/data` mount. Keep `config.yaml`, sessions, memory, skills, and selected tool-profile metadata there; do not place runtime state in the container writable layer.
- `snapshot_manager.py` names its snapshot roots explicitly and verifies Hermes archive ownership as `root:root`, exact `0700` directory/`0600` file modes, safe member types, and a consistent SQLite backup. The offline integration test creates Hermes config, memory and skill fixtures, verifies those files are in the decrypted inner archive, confirms their canary is absent from the encrypted Drive object, and restores their contents, root ownership, and private modes. It also confirms a credential file outside the selected roots is absent.
- The test's XOR `age` shim is a non-cryptographic offline test fixture; it proves that the upload path receives transformed bytes, not cryptographic strength. Production encryption remains the real `age` binary.
- The archive deliberately includes all selected snapshot roots. Therefore, any Hermes credential deliberately stored under `data/hermes` is inside the age-encrypted bundle. Do not describe this as credential scrubbing. Keep the age identity, rclone config, lab PATs, and other credentials intentionally outside those roots. Before production, decide whether Hermes provider/OAuth credentials are injected from external runtime secrets or accepted as part of the encrypted state backup, then test restore behavior for that decision.
- Verify Hermes state restores as `root:root` with private modes after clean restore, fresh-install restore, and an upgrade from a pre-Hermes snapshot. Verify worker workspace files remain UID/GID `10001:10001`. Because Hermes runs as root in the shared container, do not claim that Unix ownership prevents it from reading ARTEX `keys/` or unrelated root-readable task data; instead prove that no Hermes-exposed local execution or file-inspection tool can reach them, while every approved command remains runner-backed.

## Private Tailscale routing

- `scripts/tailscale-up.sh` implements a port-specific Hermes route on HTTPS `8443`, never invokes Funnel-on for that port, and does not add an inbound Docker/host port mapping. `ARTEX_HERMES_ENABLED` defaults off; enabling it requires the Webapp to answer on the fixed internal listener first.
- Existing ARTEX Serve/Funnel configuration remains on its current port. The Tailscale CLI and `ipn.ServeConfig` use per-port route and Funnel settings. The startup script inspects status before mutation, preserves unrelated routes, and removes only a narrowly validated prior Hermes root proxy; removing that full port entry also clears its Funnel permission. It refuses to overwrite a different handler, a TCP forward, or a nested service/foreground route. The expected `TCP[8443]` entry is Tailscale's HTTPS listener (`HTTPS: true`), not a TCP forwarding rule.
- After configuration, the script queries both `tailscale serve status --json` and `tailscale funnel status --json` without logging private host/status output. The verifier fails closed unless the current node's `8443` HTTPS listener has exactly one root proxy to the configured internal Hermes listener and Funnel is disabled. Offline unit tests cover missing, conflicting, malformed, wrong-host, and disabled states; live tailnet, certificate, authentication, WebSocket, and outside-tailnet tests are still required. Never use `tailscale serve reset` as a cleanup shortcut because it can remove the ARTEX route too.
- Test both ARTEX exposure modes: existing ARTEX Funnel/Serve on its normal port and Hermes private Serve on `8443`. From a tailnet client, verify HTTPS/certificate, sign-in, WebSocket upgrade, and a working Webapp session. From outside the tailnet, verify Hermes is unreachable. Confirm that no Funnel status, URL, auth response, or proxy logs leak into public workflow annotations.

## Validation gates

| Area | Required evidence before enabling Hermes |
| --- | --- |
| Runtime/build | Pinned Hermes image build for every supported architecture; Python/uv lock compatibility; Webapp bundle exists and starts without runtime network access. |
| Process/identity | Gateway runs as root as approved; clean signal shutdown/restart; readiness and fail-closed behavior; no extra service or host port. State remains root:root with private modes. |
| Execution security | No Hermes-exposed local shell, code execution, host-terminal, or file/process inspection; every command tool uses Runner API; worker is UID 10001, read-only-rootfs, no capabilities; no runner/Docker credentials in worker; negative filesystem/network tests pass. Explicitly retain the risk that a root compromise in the shared app container can read app-owned files. |
| Worker persistence | Fresh, restarted, killed and recreated worker can use the configured image tools and the intended `/workspace`; no assumed rootfs persistence; Hermes workspace restore ownership is tested. |
| Snapshots | `scripts/test_snapshot_restore.py`; Hermes state present only inside the age-encrypted bundle; restore on a clean directory; ownership/modes and credential-source policy pass. |
| Tailscale | Static workflow tests; real `tailscale serve status`/`funnel status`; 8443 private-only from tailnet and unreachable off-tailnet; ARTEX's existing route remains intact. |
| Compatibility/security | Upstream Hermes version/license review, dependency/CVE review, auth/WebSocket behavior, resource limits, and supported-upgrade/rollback procedure. |

## Superseded design/status records

- The previous lab plan remains historical context only. Lab integration is still partial/default-off; prior runtime preflight was not LLM-driven sample analysis, and public Funnel readiness previously failed with `HTTP=000`/`curl_exit=28`. Keep those results in the lab progress/status documents; do not convert them into a Hermes readiness claim.
- The bubblewrap backend plan is superseded by the Docker runner. Preserve the managed-execution scope, audit, and revocation requirements in `managed-execution-scope-and-audit.md`; do not revive bubblewrap as a shortcut for Hermes.

## Upstream references

- Hermes release: <https://github.com/NousResearch/hermes-agent/releases/tag/v1.0.4>
- Supported gateway Webapp CLI: <https://github.com/NousResearch/hermes-agent/blob/3158e0779add50282a6fa69e16e4eb2a26a9a623/hermes_cli/subcommands/webapp.py>
- Webapp authentication: <https://github.com/NousResearch/hermes-agent/blob/3158e0779add50282a6fa69e16e4eb2a26a9a623/apps/docs/content/en/user-guide/features/webapp-auth.md>
- Hermes Docker and persistent-state guidance: <https://github.com/NousResearch/hermes-agent/blob/3158e0779add50282a6fa69e16e4eb2a26a9a623/apps/docs/content/en/user-guide/docker.md>
- Tailscale Serve/Funnel configuration: <https://github.com/tailscale/tailscale/blob/main/cmd/tailscale/cli/serve_v2.go> and <https://github.com/tailscale/tailscale/blob/main/cmd/tailscale/cli/funnel.go>
