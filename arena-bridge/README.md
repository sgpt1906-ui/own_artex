# ArenPi — Arena AI web chats as an OpenAI-compatible API

**ArenPi** turns logged-in [arena.ai](https://arena.ai) Direct Chat web
sessions into the OpenAI-compatible API ARTEX already speaks, so ARTEX's
**planner agent** can run on Arena web chats (default model
`deepseek-v4.1-flash-high`) while workers keep using the normal LLM pool.
(The historical `arena-bridge` service and `ARENA_*` env names are kept
for deployment compatibility; ArenPi is the name of this system.)

Prompts are submitted by replicating Arena's own streaming API from the
page context (`POST /nextjs-api/stream/create-evaluation` for a fresh
chat, `POST /nextjs-api/stream/post-to-evaluation/<convId>` to continue
a thread) with a fresh reCAPTCHA Enterprise token per post, and the
answer is captured directly from the response stream — no editor typing
on the happy path. This matters because the web editor stops committing
past ~120k characters and the server rejects single API messages of
~125k+ chars: oversized prompts are therefore split into sequential
same-thread messages of at most `ARENA_API_MSG_CAP` (default 100,000)
chars, each stream fully drained before the next post. Continuation
turns send only the new delta into the same Arena thread (the thread's
original model is kept — the API rejects mid-thread model switches),
so a continuing ARTEX conversation stays one Arena chat. The classic
editor submit (type + trusted click) remains as fallback when the API
path is unavailable before posting (`ARENA_API_SUBMIT=0` disables the
API path entirely).

Each request checks out a pool slot (a tab in the headed Chromium),
submits the flattened prompt (system + transcript delta + tool specs,
with tool results fed back as `TOOL RESULT` blocks), and returns the
assistant text as a chat completion — including prompt-based tool
calling: with `tools` present the model must answer with one JSON object
(`{"tool_calls":[...]}` or `{"content":"..."}`), which the server parses
back into OpenAI `tool_calls` / `content` frames (streaming SSE
supported).

## How it is paired with ARTEX

1. The gateway runs as the optional `arena-bridge` compose sidecar
   (private `artex_backend` network, no published ports) from the same image
   as ARTEX (Playwright Chromium headed under Xvfb).
2. `scripts/arena_planner_seed.py` upserts one dedicated LLM profile —
   `Arena Planner (DeepSeek V4.1 Flash)`, provider `openai`, base URL
   `http://arena-bridge:8799/v1`, `pool_exclude=true` — and binds
   `agents[planner].llm_profile_id` to it. The binding is the
   highest-precedence routing level, so planner rounds use Arena exclusively
   (the compactor, which shares the planner runtime, follows).
3. Because the profile is pool-excluded it can never enter the general
   failover chain. With the deployment default `llm_pool_bind_fallback=true`,
   a bridge outage fails planning over to the pool instead of stalling tasks.

Enable it per session in Drive `session-config.json`:

```json
{
  "arena_planner": "true",
  "arena_planner_model": "deepseek-v4.1-flash-high",
  "arena_api_key": ""
}
```

`arena_planner` defaults to `false`. `arena_api_key` is optional: when empty
the gateway generates one into `data/arena-bridge/arena_api_key.txt` and the
seed step reads it back from the sidecar. Auto-continue sanitizes all three
keys into run-artex workflow inputs.

## One-time Arena login (cookie seeding)

The browser runs headed under Xvfb with no interactive display, so log in by
injecting cookies exported from a normal browser you are already logged into
arena.ai with:

1. On arena.ai, export cookies for the domain (e.g. the *Get cookies.txt
   LOCALLY* extension → `arena.ai` → export).
2. Get the file into the deployment's `data/arena-bridge/` directory
   (panel file manager, or `docker compose cp cookies.txt arena-bridge:/app/data/arena-bridge/`).
3. Restart the sidecar — the entrypoint auto-seeds `/app/data/arena-bridge/cookies.txt`
   on boot (then deletes it), or seed immediately inside the sidecar
   (CDP is loopback-only there by design):

```bash
docker compose exec -T arena-bridge python3 /opt/arena-bridge/arena_seed_cookies.py /app/data/arena-bridge/cookies.txt
```

The seeder only reports `LOGGED IN` when an `arena-auth-prod-*` cookie
survives navigation to `arena.ai/direct` — the server strips the auth
cookies of rejected/rotated sessions, and the anonymous page shows a
composer too, so editor presence alone proves nothing. On rejection the
cookies file is kept for a later retry. The profile lives in `data/arena-chrome-profile`, so the login
rides normal Drive snapshots (full checkpoints). When Arena expires the
session, planner calls start failing with "Arena session not logged in" and
planning falls back to the pool — just re-seed.

## Gateway API

| Endpoint | Notes |
|---|---|
| `POST /v1/chat/completions` | OpenAI-compatible; `stream:true` → true SSE deltas from the live transcript (+ heartbeat comments in tool mode) + `finish_reason` + `data: [DONE]` (+ usage chunk when `stream_options.include_usage`) |
| `POST /ask` | `{"model", "prompt"}` → `{"ok", "response", "chat_url"}` |
| `GET /v1/models` | Arena picker ids (auth required) |
| `GET /health` | liveness (no auth) |
| `GET /health/deep` | browser alive + current page (auth required) |
| `GET /metrics` | request/error counters by code + pool snapshot (auth required) |
| `GET /captcha/state` | slots parked on a Security Verification hold (auth required) |
| `GET /captcha/screenshot.jpg?slot=N` | live JPEG of a held tab (auth required) |
| `POST /captcha/click` | `{"slot", "x", "y"}` trusted click in a held tab; `x`/`y` are CSS pixels in the tab viewport (auth required) |

Upstream failures are mapped to typed OpenAI-style errors so ARTEX's
pool/breaker can react correctly: `503 slots_busy`, `504 upstream_timeout`,
`429 rate_limit_exceeded`, `401 session_expired`, `502
arena_navigation_failed` / `arena_ui_changed`, `503 browser_unavailable`,
`503 security_check_required` (after the captcha hold expires), `502
arena_generation_error`, `504 arena_no_progress`
(retryable ones carry `Retry-After`).
| `GET /ui` | web playground (paste the API key in the sidebar) |

Auth: `Authorization: Bearer <key>` or `X-API-Key: <key>`.
`max_tokens`, `temperature`, `stop`, `reasoning_effort` etc. are accepted and
ignored — the web chat has no knobs for them.

Models include `deepseek-v4.1-flash-high`, `deepseek-v4.1-flash-max`,
`Max`, `Router`, `gemini-3.8-flash-high`, `gpt-6-luna-max`, `kimi-k3.1-pro-max`,
`claude-sonnet-5-5-high`, and others from Arena's picker; the authoritative
list is `GET /v1/models`.

## Structural limits (by design of a web-chat bridge)

- **One browser, parallel tabs** (`ARENA_BROWSER_SLOTS`, hard cap 32 in one
  Chromium; compose sets 20): each request checks out its own Arena tab, so
  concurrent calls proceed in parallel instead of serializing (a few seconds per short prompt via the streaming API;
  longer for planner-sized generations). Failed chats recycle
  their tab. Arena-side per-account rate limits are then the real ceiling.
  To scale beyond one account, run one bridge per account
  (`docker-compose.arena-fleet.yml` adds bridges 2–5, each with its own
  Chromium port, profile dir, cookies and gateway key) and point separate
  ARTEX profiles at each bridge endpoint.
- **Planner exclusivity**: the ARTEX seed binds the planner agent with
  `llm_exclusive=true`, so planning uses this gateway alone and fails loudly
  if it is down — it never falls back to the pool or other LLM profiles.
- **Continuation, not statelessness**: when an ARTEX turn continues the
  previous transcript, ArenPi sends only the delta into the same Arena
  thread (pool owner-affinity keeps the slot); otherwise a fresh chat
  is opened. Very long threads still accumulate Arena-side context,
  and prompts over the per-message cap are chunked (see above) at the
  cost of extra sequential messages.
- **Prompt-based tool calling**: very long tool schemas or models that don't
  follow the single-JSON rule can mis-format; the parser tolerates fences
  and surrounding prose and falls back to raw text.
- **Arena free-tier rate limits** apply; the gateway surfaces Arena's error
  text in its 502 bodies and ARTEX's bind fallback covers outages.

## Configuration (environment)

| Var | Default | Meaning |
|---|---|---|
| `ARENA_PROFILE_DIR` | `<bridge dir>/arena-profile` | Chromium user-data-dir (compose: `/app/data/arena-chrome-profile`) |
| `ARENA_API_KEY_FILE` | `<profile parent>/arena_api_key.txt` | load-or-create gateway key |
| `ARENA_API_KEY` | — | gateway key directly (wins over file) |
| `ARENA_CHROME_BIN` | auto-detect | Chromium binary (system, then Playwright cache) |
| `ARENA_BRIDGE_BIND` | `127.0.0.1` | HTTP bind (compose sets `0.0.0.0` on the private network) |
| `ARENA_BRIDGE_PORT` | `8799` | HTTP port when `--port` absent |
| `ARENA_API_SUBMIT` | `1` | submit via Arena's streaming API from page context (see intro); `0` = classic editor submit only |
| `ARENA_API_MSG_CAP` | `100000` | max chars per API message before chunking into sequential same-thread messages (server rejects ~120k+; values below 10000 are clamped up) |
| `ARENA_API_STREAM_WAIT_S` | `180` | per-chunk wait cap for a streaming API response before the post is treated as failed |
| `ARENA_CHAT_TIMEOUT` | `600` | seconds to wait for one Arena answer |
| `ARENA_NO_PROGRESS_TIMEOUT` | `60` | abort a send with no generating/answer progress for this long (0 = off); actively generating answers still get `ARENA_CHAT_TIMEOUT` |
| `ARENA_CAPTCHA_WAIT` | `180` | park a chat that hits Arena's Security Verification check for in-tab solving (>0 seconds, then `503 security_check_required`; `0` = hold until solved — manual mode; `<0` = fail fast); the screenshot/click surface above is proxied by ARTEX at `/api/arena-captcha/*` (bridges 1–3) so the operator can solve it from the panel (Function → Browser → Arena captcha); generation resumes when the check clears |
| `ARENA_CAPTCHA_NOTIFY_TOPIC` / `_SERVER` / `_TOKEN` | — / `https://ntfy.sh` / — | ntfy topic (+ optional server/Bearer token) pinged once when a hold starts, so the operator knows to solve the check in the ARTEX UI; unset topic = no notifications |
| `ARENA_BRIDGE_NAME` | `arena-bridge` | label used in captcha notifications (set per fleet bridge) |
| `ARENA_CAPTCHA_UI_URL` | — | optional "Solve in ARTEX" button link added to the ntfy notification |
| `ARENA_CAPTCHA_SOLVER_URL` / `_MODEL` / `_KEY` | — | optional OpenAI-compatible vision endpoint asked for captcha click points from screenshots (e.g. a leftover SandBase/TokenHarbor profile); unset = manual solving only. reCAPTCHA image challenges are not reliably solvable this way, so manual solving in the ARTEX UI is the primary path |
| `ARENA_SLOT_WAIT_TIMEOUT` | `ARENA_CHAT_TIMEOUT+120` | seconds to wait for a free slot before `503 slots_busy` |
| `ARENA_BROWSER_SLOTS` | `5` | parallel Arena tabs in the one Chromium (1–32) |
| `DISPLAY` | `:99` | X display for headed Chromium |

Run the tests (no Chromium needed — stub browser + pure protocol functions):

```bash
python3 arena-bridge/test_arena_api_server.py
```
