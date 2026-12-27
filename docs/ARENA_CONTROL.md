# Arena Container Control (v2)

Persistent whole-environment control for the external Arena operator during a
live ARTEX session: configure anything in the environment, or run any command
in an emergency. This supersedes the one-shot v1 executor
(`scripts/arena_ops.py`, see [ARENA_OPS_BRIDGE.md](ARENA_OPS_BRIDGE.md)) for
interactive work; v1 remains as a simple fallback.

## How it works

`scripts/arena_control.py` runs as a host-side daemon on the GitHub runner,
started and supervised by the session watch loop in `run-artex.yml` (restarted
if it exits, stopped before the final snapshot). It exchanges sequenced JSON
frames with Arena through Drive files — the only channel that works, since
Arena has no network route to the ephemeral runner/tailnet:

```
gdrive:own_artex_state/control/arena/v2/
  heartbeat.json                 daemon liveness (run_id, sessions, updated_at)
  kill                           if present: daemon pauses, executes nothing
  cmd/<session>/<seq:06d>.json   Arena writes frames (seq strictly increasing)
  res/<session>/<seq:06d>.json   daemon writes results (rewritten while running)
  files/in/<name>                Arena -> container uploads
  files/out/<name>               container -> Arena downloads
```

Flow: wait for a fresh `heartbeat.json` (status `running`, current `run_id`
in `control/status.json`) → write `cmd/<session>/000001.json` → poll the
matching `res/.../000001.json` until `state` is `done`/`error` (it is
rewritten with new output while `running`) → next seq. Exactly one writer
(Arena) and one reader (daemon) per path; processed seqs are recorded so
frames never execute twice, including across daemon restarts. Remove the
`kill` file to resume after a pause.

Each session is a long-lived root shell (`docker compose exec` into a service,
or a local shell for the runner `host`): cwd, exported env, and shell state
persist across frames. Interactive-bash targets report completion via
`PROMPT_COMMAND` sentinels, so `stdin` frames reach foreground programs
(REPLs, `read`, installers) instead of being eaten as the next queued command.
Alpine targets (`postgres`, `tailscale`) use a plain-sh sentinel line: full
exec support, but stdin-to-foreground is best-effort there.

Latency honesty: round-trips are tens of seconds (Drive polling + connector).
This is a persistent remote shell by correspondence, not a real-time TTY.

## Targets

`target` per frame (session binds to its first target): `artex` (default),
`postgres`, `artex-runner`, `artex-worker`, `artex-egress-proxy`, `tailscale`,
`host` (the ephemeral runner VM itself — docker compose, journal, disk,
everything). All root.

## Frames

Common fields: `run_id` (required in practice — must match `status.json`),
`expires_at` (optional ISO expiry, fail-closed), `timeout` (seconds, cap 3600).

| type | fields | notes |
|---|---|---|
| `open` | `target` | create the session shell |
| `exec` | `target`, `command`, `block` | run in the session shell. `block:true` waits for completion (up to `timeout`); otherwise returns `running` immediately and the res file updates as output arrives. Long-running work keeps running between polls; check with `poll`. |
| `stdin` | `text` | write raw text to the session shell/program (REPL input, installer answers). At a shell prompt, text executes as commands — terminal semantics. |
| `poll` | `for_seq` | snapshot of an earlier exec: state/exit/output so far. |
| `signal` | `signal` (`INT`/`TERM`/… or number) | signal the session process group (e.g. interrupt a stuck foreground program). |
| `close` | — | terminate the session shell. |
| `upload` | `drive_path` (mailbox-relative, e.g. `files/in/x`), `container_path`, optional `mode` | Arena places the file under `files/in/` first; daemon copies it into the container/host with sha256 reported. |
| `download` | `container_path`, optional `drive_path` (default `files/out/<basename>`) | daemon copies the file out to Drive; result carries `size` + `sha256`. |
| `api` | `method`, `path`, `body`/`json` | same as a v1 API op (admin login on the runner). |

Result frames: `{seq, session, type, state: running|done|error, ok, exit,
output, started_at, updated_at, ...}`. Output is stream-merged (stdout+stderr),
per-result capped at 256k chars with head-truncation noted.

Example — configure the artex container and install a tool:

```json
{"type": "exec", "session": "fix1", "target": "artex", "run_id": "12345678901",
 "command": "apt-get update -qq && apt-get install -y -qq jq sqlite3 && jq --version"}
{"type": "poll", "for_seq": 1}
```

## Emergency playbook (examples)

All via `exec` frames; pick the target that matches the blast radius.

- **What is running / disk / memory (host):**
  `docker compose -f docker-compose.deploy.yml ps; df -h; free -m; uptime`
- **Container logs:** host →
  `docker compose -f docker-compose.deploy.yml logs --tail=200 artex`
- **Restart a service:** host →
  `docker compose -f docker-compose.deploy.yml restart artex`
  (expect the container-control session shell in it to die if you restart its own target)
- **Install/configure inside artex:** artex →
  `apt-get update && apt-get install -y <pkg>`; edit files with `upload`, then verify with `exec`.
- **Database peek:** postgres → `psql -U artex -c '\dt'` (adjust user/db to the deploy env).
- **Kill a stuck foreground job:** `signal: INT` frame, then `poll` the exec seq; escalate `TERM`.
- **Grab evidence/logs out:** `download` frame for the file, then read it from Drive `files/out/`.
- **Pause all control instantly:** create `control/arena/v2/kill` in Drive — the daemon stops executing within one poll (~10s) and heartbeats `paused_by_kill`. Delete it to resume.
- **Request a clean Stop & Save:** host →
  `python3 scripts/snapshot_manager.py control request-stop --remote "$ARTEX_DRIVE_REMOTE" --rclone-config "$ARTEX_RCLONE_CONFIG" --reason "arena emergency stop"`
  (never hard-cancel the run mid-save).

## Safety

- Trust boundary is the private Drive `control/` folder plus `run_id`
  binding; there is no other authentication. Never put secrets in frames or
  print credentials into shell output (transcripts persist in Drive results).
- Frames are exactly-once but not transactional. Re-read state before
  retrying a mutating command, and always use a fresh seq.
- Changes under `/app/data`, `/app/keys`, `/app/skills` persist into the next
  snapshot; apt installs and other container-layer changes are ephemeral to
  the session (same as ARTEX tools) — reinstall in the next session or bake
  into the image.
- The daemon stops before the final snapshot, and `kill` pauses it instantly;
  checkpoints keep priority (daemon is niced and polls Drive at 10s cadence).
