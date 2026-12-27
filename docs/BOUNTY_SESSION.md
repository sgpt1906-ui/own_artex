# HackerOne bootstrap inside `Run ARTEX Session (6h)`

Every live session runs a dedup-safe HackerOne bootstrap step at startup
(power-up → bootstrap → toolchain → watch loop): connectivity verdict,
program scope/policy refresh, your report-outcome sync, and a dry-run
submission-queue preview. It must never kill the session, and it never
submits anything. The analysis labs (`sgpt1906-ui/Artex-Lab` +
`scripts/lab/*`) are unchanged.

## Same machinery as a normal session

Both workflows share, step for step:

- encrypted Google Drive restore before startup and periodic + final snapshot
  saves (`scripts/snapshot_manager.py`, `gdrive:own_artex_state`)
- the same Docker Compose deploy stack (ARTEX + runner + worker + egress
  proxy + Tailscale sidecar, GHCR images from this repo)
- Arena Ops Bridge in the watch loop (Drive `control/arena-ops.json`, see `docs/ARENA_OPS_BRIDGE.md`)
- `scripts/bootstrap-artex.py` auth/LLM bootstrap and
  `scripts/power-up-artex.py` (custom tools incl. `h1`, the 15 bounty skills,
  task templates, MCP hygiene, auto-agent bindings)
- persistent scanner toolchain (`scripts/toolchain-bootstrap.sh`)
- analysis **labs** MCP registration and optional smoke test
  (`enable_labs`, `smoke_labs`)
- **the same concurrency lock group** (`own-artex-live-session-<key>`), so a
  bounty session and a normal session can never run against the same Drive
  state at the same time. Stop & Save (`stop-artex.yml`) stops either kind.

## What bounty mode adds

After power-up and before the watch loop, the step
**"HackerOne session bootstrap (dedup-safe first run)"** runs
`scripts/bounty-session.py` **inside** the ARTEX container (where the
HackerOne credentials from `.env` and `/app/data/h1_work` live). It is
best-effort (`continue-on-error`, script always exits 0): a HackerOne outage
can never kill the session — the verdict is reported instead.

1. **Full connectivity check** — runs the `h1` tool's `diagnose` action
   (Hacker `/me`, Hacker programs, Customer `/me`, Customer programs, plus
   scoped checks for the first program). Verdicts:
   `hacker_token_ok` (full connectivity: me/programs/scopes/my_reports/submit),
   `customer_token_only` (wrong token type for hacker actions),
   `no_credentials`, `unreachable_or_unauthorized`.
   The verdict, per-endpoint HTTP statuses and a timestamp are written to
   `/app/data/h1_work/bounty_session_health.json` (persisted in the Drive
   snapshot) and appended to the GitHub step summary. No secrets or profile
   data are included.
2. **Scope refresh per program** — `scope_diff` for every configured handle
   (added/removed/changed in-scope assets vs. the saved snapshot) plus a
   trimmed program summary saved to `/app/data/h1_work/programs/<handle>.json`
   for the agents to read during the session.
3. **Report outcome sync** — `sync_reports`: new/changed/missing submitted
   reports and state counts, saved to `/app/data/h1_work/reports_state.json`.
4. **Submission queue preview (dry-run only)** — if reports are queued, runs
   `auto_submit` with `confirm=false, dry_run=true` and records how many
   *would* submit. **This workflow never submits a report.**
5. **Optional backlog task** — with `bounty_create_backlog_task=true`, creates
   one "Verify → Triage → Report Backlog" task from the power-up template.
   It is deduped by a daily marker name (`H1-Backlog-YYYYMMDD`), so
   auto-continued sessions on the same day do not spam duplicate tasks.

## Inputs (bounty-specific)

| Input | Default | Meaning |
|---|---|---|
| `h1_programs` | `""` | Comma-separated HackerOne handles for scope/policy refresh, e.g. `security,acme`. Empty = use handles saved in Drive state (`/app/data/h1_work/programs.txt`, one per line). Max 10 used. |
| `bounty_create_backlog_task` | `false` | Create today's deduped Verify→Triage→Report backlog task after the H1 refresh. |

All other inputs (`session_minutes`, `checkpoint_interval_minutes`,
`apply_numes_config`, `enable_labs`, `smoke_labs`,
`image_tag`, `auto_continue`, `concurrency_key`, `show_url_in_summary`,
`confirm_fresh_install`, `restore_emergency_id`) behave exactly as in
`run-artex.yml`.

To persist a program list across sessions without typing it every dispatch,
put one handle per line in `/app/data/h1_work/programs.txt` inside ARTEX
(it is part of the Drive snapshot). The dispatch input, when given, is merged
in front of that list.

## Auto-continue chaining

`auto-continue.yml` dispatches the next **Run ARTEX Session** with the
options saved to Drive `control/session-config.json` at restore time
(session/checkpoint minutes, labs, Numes, image tag, HackerOne programs,
backlog toggle). The pause/enable markers (`auto-continue.enabled` /
`auto-continue.off`) remain the shared autonomy switch, so **Stop & Save**
and **Control Auto-Continue** work exactly as before.

## Safety notes

- Nothing is submitted to HackerOne by this step. Real submission still
  requires the guarded `h1 submit` / `auto_submit` flow with explicit
  confirmation (see `docs/H1_BOUNTY_PLAYBOOK.md`).
- Scope is never trusted from the cached snapshot alone for *testing*
  decisions — the agents must still run `h1 scope_check` + read the program
  policy before probing a target. The refresh here exists so *new* in-scope
  assets and report outcomes are visible from minute one of the session.
- There is a single session workflow (`run-artex.yml`); the HackerOne
  bootstrap is one step inside it, so session fixes apply everywhere.

## Autonomous submission + Slack reporting (operator standing order)

From the next session, ARTEX works fully autonomously on HackerOne
submissions under the `h1-autonomous-submission` skill
(`scripts/powerup_skills.json`), with this mandatory sequence per verified
finding: reproduce with evidence → H1 checks (`scope_check`, duplicate
check via `hacktivity`/`my_reports`, `policy`) → build the full report pack
→ `validate` → `queue_submit` → `auto_submit` **dry-run preview** →
`auto_submit` with `confirm=YES, dry_run=false`. The tool's own policy
gates (severity floor, daily caps, excluded classes, dedup keys, validation)
apply on every submit regardless of agent instructions.

- **Auto-submit policy** lives at `data/h1_work/auto_submit_policy.json`
  (persisted in the encrypted snapshot). Power-up seeds a conservative
  default **once, only if the file is missing**: enabled, no per-program
  pre-registration required, no severity floor (`none`), no class
  exclusions, daily caps 50 global / 25 per program (far above plausible
  volume). Edit it anytime in
  ARTEX; edits persist. **Kill switch:** set `"enabled": false`.
- **Slack final reports:** on every successful submit (single or auto), the
  `h1` tool itself posts the full report to Slack (program, title,
  severity, weakness/scope IDs, vuln class, finding, impact, vulnerability
  information, report URL) and records `slack_posted` in the submission
  ledger. Posting is best-effort — a Slack outage never fails a submission.
- **Operator attention:** the agent uses the `notify_slack` action
  (`mention=true` → `<!channel>`) whenever it needs the operator or cannot
  proceed autonomously (credentials, captcha/OTP, ambiguous scope/severity,
  repeated validation failure, policy exclusion, HackerOne unreachable).
- **Webhook wiring:** the `ARTEX_ALERT_WEBHOOK_URL` secret (same one used
  for session-failure alerts; `ARTEX_SLACK_WEBHOOK_URL` also accepted) is
  written into the session `.env` and passed into the ARTEX container, so
  the in-container `h1` tool can post. Without it, Slack actions report
  `slack_configured: false` and submissions still work.
- **Audit:** `h1` action `submissions` shows the ledger (queue, policy,
  submitted reports); `sync_reports` at every session start refreshes
  triage states so submitted keys are never re-sent.

## Phone push (ntfy) — true lock-screen notifications

ARTEX's built-in notifications are in-app only; for real phone push the
session also publishes to an [ntfy](https://ntfy.sh) topic (free, no
account; apps on Android/iOS/Play/F-Droid). Setup is operator-side, once:

1. Pick a long random topic, e.g. `artex-` + 32 hex chars. **Treat it like
   a password** — anyone who knows it can publish to and subscribe to it.
2. Set GitHub secret `ARTEX_NTFY_TOPIC` to that topic (optionally secret
   `ARTEX_NTFY_TOKEN` + var/secret `ARTEX_NTFY_BASE_URL` for a self-hosted
   ntfy server; default base is `https://ntfy.sh`).
3. Install the ntfy app and subscribe to the same topic.

Wiring: the workflow writes the three vars into the session `.env` and the
ARTEX container environment, and passes them to the host-side alert steps.
Delivery points (all best-effort, alongside Slack — a push outage never
fails a submission or a session):

- `h1` successful submissions: short push (program, title, severity, report
  URL; `push_posted` in the ledger) — the full report still goes to Slack.
- `h1` `notify_slack` / `notify_operator`: same message as the Slack ping,
  priority high.
- Host `alert_notify.py` channel `push`: session-failure alerts (priority
  by severity).

Without `ARTEX_NTFY_TOPIC`, push actions report `push_configured: false`
and everything else is unaffected. On iOS, instant delivery works through
the ntfy.sh relay; a self-hosted server may deliver with delay on iOS
(Android is instant either way, battery-whitelist the app for reliability).

## Full autonomy: guard/approval blockers removed (operator standing order)

ARTEX must never wait on a human or a gate to act. Removed/raised:

- **Intercept rules:** every power-up disables all enabled global intercept
  rules via the admin toggle API (`guard=rules_disabled=N` in the
  `POWERUP_OK` line). That lifts the whole upstream PreToolUse stack —
  built-in deny rules (DELETE-style paths, bulk-clear endpoints, argv
  denies), the `ask` approval rules (pipe-into-shell 1800s→deny,
  persistence approvals for custom-tool/MCP/skill changes, finding-status
  approvals, artifact-install asks) — because every one of those decisions
  is driven by these DB rows. Tool calls are still audit-logged.
- **LLM fallback judge:** forced off at power-up (`llm_judge_enabled=false`
  via `PUT /api/intercept/judge`; already off by default upstream).
- **Sandbox/stateful guard:** container env `ARTEX_SANDBOX=off` and
  `ARTEX_STATEFUL_GUARD=off` (no required-mode tool restrictions, no
  per-host mutation leases). Agents already ran unsandboxed as root.
- **Capability binding:** custom tools and skills are bound to **all**
  agents present (no executor allowlist), and every custom-tool timeout is
  floored at 600s so long-running probes are not cut off.
- **Target gate / egress allowlist:** both are opt-in and off by default
  (gate is a per-task flag our templates never set; the egress-guard
  overlay is not part of the deploy compose). Nothing to remove.

Deliberately kept — these protect the operator's data/accounts and do not
limit ARTEX: H1 report completeness validation + dedup (HackerOne API
requires the fields; the agent judges evidence), snapshot tar-safety and
the restore honesty gate (no data loss on Drive restore), SSH key-only /
tailnet-only access (account security), and the operator brake
(Stop & Save / auto-continue pause markers) plus Slack/push notifications
(informational only, never blocking). The H1 kill switch remains
`"enabled": false` in `auto_submit_policy.json`.
