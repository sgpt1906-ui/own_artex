# Arena Ops Bridge (v1, one-shot ops)

For persistent whole-environment sessions (configure anything, emergency
commands, all containers + runner host) use the v2 control daemon:
[ARENA_CONTROL.md](ARENA_CONTROL.md). This v1 batch protocol remains as a
simple fallback.

The Arena Ops Bridge replaces the former in-container agent. Arena cannot run
inside the ephemeral GitHub Actions container, so it operates ARTEX from
outside through Drive files that the session watch loop polls on the runner.

## Files

All paths are under the private Drive state root (`gdrive:own_artex_state/`):

| File | Direction | Purpose |
|---|---|---|
| `control/status.json` | session → Arena | Live phase, run id, checkpoint/power-up/H1 state, last bridge batch |
| `control/arena-ops.json` | Arena → session | One queued ops batch (overwritten each batch) |
| `control/arena-ops-result.json` | session → Arena | Results for the last executed batch |

## Batch protocol

Overwrite `control/arena-ops.json` with one JSON object:

```json
{
  "id": "20261227T120000Z-0001",
  "run_id": "12345678901",
  "expires_at": "2026-12-27T13:00:00Z",
  "ops": [
    {"type": "api", "method": "GET", "path": "/api/stats", "timeout": 30},
    {"type": "shell", "command": "cat /app/data/h1_work/bounty_session_health.json | head -c 4000", "timeout": 60}
  ]
}
```

Rules:

- `id` is required and must be fresh for every batch. The watch loop records
  the last executed id and never executes the same id twice in a session. At
  watch-loop startup it also seeds that record from any existing
  `arena-ops-result.json`, so the final batch of a previous session is not
  replayed by the next session.
- `run_id` should be the current run id from `control/status.json`
  (`run_id`). A batch addressed to a different run is consumed without
  executing. Always read `status.json` immediately before queueing a write or
  submission batch so a stale session cannot receive it.
- `expires_at` is optional but recommended for state-changing batches. Expired
  or unparseable expiries fail closed (consumed, not executed).
- Queue exactly one batch at a time. Wait for `arena-ops-result.json` with the
  same `id` (or `arena_ops_last_id` in `status.json`) before queueing the next
  batch; overwriting an unexecuted batch replaces it.
- Poll cadence is about once per watch-loop minute, plus Drive request time.
  The executor has a 180-second batch budget in the workflow, individual op
  timeouts are capped at 600 seconds and by the remaining budget. Long-running
  work should be created as ARTEX tasks/conversations through the API rather
  than by blocking a shell op.

## Op types

### API ops

```json
{"type": "api", "method": "POST", "path": "/api/conversations/123/messages", "body": {"content": "Continue the verified finding only."}, "timeout": 60}
```

- `method`: `GET`, `POST`, `PUT`, `PATCH`, or `DELETE` (default `GET`).
- `path`: must start with `/api/`.
- `body` (or `json`): optional JSON request body.
- The executor logs in once per batch as the ARTEX admin using the runner's
  `ARTEX_ADMIN_PASSWORD` secret and sends the bearer token. The password never
  goes into Drive ops/results.

### Shell ops

```json
{"type": "shell", "command": "id; ls /app/data/h1_work | head", "timeout": 120}
```

- Runs with `docker compose exec -T artex sh -lc <command>` on the runner, so
  it executes as root inside the ARTEX container (the same context ARTEX tools
  use in this deployment).
- `command` is capped at 8000 characters. Prefer short, read-only commands;
  use API ops for state changes where possible.

## Results

After execution the watch loop uploads `control/arena-ops-result.json`:

```json
{
  "id": "20261227T120000Z-0001",
  "executed_at": "2026-12-27T12:01:00Z",
  "results": [
    {"i": 0, "type": "api", "ok": true, "status": 200, "output": "..."},
    {"i": 1, "type": "shell", "ok": true, "exit": 0, "output": "..."}
  ]
}
```

- `output` is capped at 8000 characters per op (stdout plus stderr for shell).
- HTTP errors are reported as `ok:false` with `status` and body rather than
  raised; executor errors are reported per-op with `error`.
- The executor always exits successfully on handled paths so a bad batch can
  never break the watch loop/checkpoints. Upload failures are logged as a
  workflow warning and `status.json` may not advance.

## Safety notes

- Only the private Drive `control/` folder is the channel. Never put secrets
  in ops files or shell commands, and avoid commands that print credentials —
  results are written back to Drive.
- Treat every batch as exactly-once but not transactional: a batch can be
  partially completed if later ops fail or exhaust the time budget. Make
  batches idempotent where possible, re-read state before resubmitting, and
  give every retry a new `id`.
- H1 submissions still require the normal ARTEX-side checks (scope, policy,
  duplicate/Hacktivity + own reports, `validate`, complete required fields)
  inside the `h1` tool / auto-agent flow. The bridge only transports Arena's
  instructions; it does not bypass those gates.
- Stop & Save and session-end take precedence: bridge polling is skipped in
  the final 5 minutes of a session so the final encrypted snapshot is never
  delayed by an ops batch.
