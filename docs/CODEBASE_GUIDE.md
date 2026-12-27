# ARTEX Codebase Guide (simple words)

This guide explains what this codebase is, how the pieces fit together, and
how your custom session system works. For step-by-step operating instructions
see [WORKFLOW_GUIDE.md](WORKFLOW_GUIDE.md); for HackerOne details see
[BOUNTY_SESSION.md](BOUNTY_SESSION.md).

## 1. What ARTEX is, in one paragraph

ARTEX is an AI assistant for security testing. You talk to it in a web UI.
It plans work as **tasks**, runs security **tools** (scanners, probes,
custom scripts), captures network **traffic**, stores **evidence**, and
helps turn findings into reports. Behind the chat there are several worker
programs ("agents") with different skills. Everything runs in Docker
containers; in your setup the containers live for about 6 hours per
GitHub Actions session, and the memory (database + files) is saved to
Google Drive between sessions.

## 2. Main folders (the map)

| Folder | What lives there (simple words) |
|---|---|
| `server/` | The main ARTEX web app backend (Go). Login, tasks, agents, tools, chat, API. |
| `web/` | The browser UI you click on (React/TypeScript). |
| `agent/` | Agent brains/workers: planning, tool calling, memory, LLM calls. |
| `db/` | Database code and migrations (how the PostgreSQL memory is stored). |
| `traffic/` + `wire/` | Network traffic capture/analysis and the low-level HTTP/TCP "wire" handling. |
| `intercept/` | Traffic interception rules: what is allowed, what needs approval. |
| `sandbox/` | Isolated worker containers that run untrusted tools. |
| `skills/` | Skill guides (`SKILL.md`) that teach agents how to do specific jobs. |
| `scripts/` | Helper scripts: snapshots, power-ups, labs, benchmarks, and tests. |
| `scripts/powerup-tools/` | Extra Python security tools added on top of ARTEX. |
| `cmd/` | Small command-line programs. |
| `notify/`, `report/`, `sourceintel/`, `egress/`, `jepa/`, `jepa_service/` | Notifications, report building, source-code intel, egress-proxy safety, and the JEPA model service. |
| `docs/` | Documentation (this guide, workflow guide, bounty guide). |
| `.github/workflows/` | GitHub Actions workflows: sessions, CI, image builds, rollback. |

## 3. How it runs (the picture)

- One **session** = one GitHub Actions run (max ~6 hours) on this repo.
  It starts Docker containers: PostgreSQL (memory), ARTEX in the app
  container, a runner/worker system, an egress proxy, and a Tailscale
  sidecar for private access.
- A separate repo, `sgpt1906-ui/Artex-Lab`, runs the heavy analysis labs
  (static / android / windows) on their own runners. ARTEX talks to them
  through MCP tools (`lab_start`, `lab_exec`, ...). Labs are not changed
  by the session workflows.
- **Arena Ops Bridge** (`scripts/arena_ops.py`) lets the external Arena operator
  agent drive ARTEX during a session: it polls Drive `control/arena-ops.json`,
  executes ARTEX API / container-shell ops on the runner, and writes
  `control/arena-ops-result.json`. See `docs/ARENA_OPS_BRIDGE.md`.

## 4. Where the memory lives (Google Drive)

- Drive folder `own_artex_state/` holds encrypted snapshots:
  `snapshots/` (parts `*.part-####` + `.sha256` + a `.json` descriptor per
  snapshot), `latest.json` (current pointer), `latest-prev.json` (previous
  known-good pointer, used by rollback), and `control/` (live
  `status.json`, `session-config.json`, URL pointer, stop markers, error log).
- A snapshot suitcase contains: a PostgreSQL dump, `data/` (task files,
  evidence, installed toolchain, HackerOne work), `keys/`,
  `skills/`, and the lab broker DB. It is encrypted with `age` before
  upload; the private key never leaves GitHub Secrets.
- **Quick vs full saves:** most checkpoints (every `checkpoint_interval_minutes`,
  default 20) upload only database + `keys/` (small "quick" overlay); every
  `full_checkpoint_every` checkpoints (default 6) and the final save upload
  everything ("full"). Unchanged state (fingerprint match) is skipped.
  Retention keeps the newest 3 snapshots, always protecting the current,
  previous, and any quick snapshot's full base.
- Secrets (Drive rclone config, age keys, passwords, Tailscale, optional
  SSH public key, optional alert channels) live **only** in GitHub Secrets,
  never in Drive snapshots or in git.

## 5. Access during a session

- ARTEX UI: tailnet HTTP via Tailscale Serve (`http://artex-http.<tailnet>.ts.net`).
- Arena Ops Bridge: Drive `control/arena-ops.json` → `control/arena-ops-result.json` (no extra web UI/port). Persistent whole-environment control (all containers + runner host) is the v2 daemon in `scripts/arena_control.py` — see `docs/ARENA_CONTROL.md`.
- Emergency SSH (optional, off by default): key-only root shell in the
  container via tailnet TCP 2222. Enable by setting the
  `ARTEX_SSH_AUTHORIZED_KEY` secret to an OpenSSH **public** key. See
  WORKFLOW_GUIDE "Emergency SSH terminal".
- There are no public tunnels and no Funnel. Your device must be on the tailnet.

## 6. HackerOne flow in a session

At startup (after power-up) a best-effort step checks the HackerOne token,
refreshes the scope/policy of the programs you list (`h1_programs` input or
Drive `h1_work/programs.txt`), syncs the status of your submitted reports,
and previews the dry-run submission queue. It **never submits**. The `h1`
tool (`scripts/powerup-tools/h1.py`) plus skills such as
`h1-program-rubric`, `h1-duplicate-hunter`, and `hackerone-submission-pack`
guide the actual bounty work. Optional backlog tasks are deduped by date.

## 7. Tools and skills

- **Baked into the image:** nuclei, httpx, subfinder, katana, ffuf, dalfox,
  sqlmap, nuclei-templates, plus wordlists. Rebuilt by the
  "Build & Push Images" workflow.
- **Installed per session into persisted `data/toolchain`:** Go toolchain and
  extra scanners (gau, naabu, anew, qsreplace, ...). Survives in snapshots.
- **Power-up Python tools** (created/bound at startup if missing):
  `access_matrix`, `bypass_403`, `cache_probe`, `graphql_probe`, `jwt_lab`,
  `js_secrets`, `openapi_map`, `param_miner`, `race_probe`, `takeover_check`, `h1`.
- Agents run as root in the container with direct internet egress by
  design, so they can download/install tools during a session; anything
  installed outside `data/` is lost when the container ends.

## 8. GitHub workflows (what each one does)

| Workflow | Job in simple words |
|---|---|
| `run-artex.yml` | The 6-hour live session: restore → boot → expose → power-up → HackerOne → watch loop with checkpoints → final save. |
| `auto-continue.yml` | After a successful session, starts the next one using the Drive-saved session config (if autonomy is enabled). |
| `stop-artex.yml` | "Stop & Save": drops a marker; the live session saves and exits. |
| `rollback-artex.yml` | One-click pointer rollback to `latest-prev.json` or a chosen snapshot ID (dry-run first, reversible). |
| `autonomy-control.yml` | Enables/disables auto-continue markers in Drive. |
| `build-image.yml` | Builds and pushes the Docker images to GHCR. |
| `ci.yml` | Tests: Go, Python, shell, web, helm, JEPA, govulncheck. |
| `release.yml`, `bot.yml` | Releases and bot helpers. |

## 9. Your custom layer vs upstream ARTEX

This repo started as upstream `BaaRai/ARTEX` plus your session system.
Your added/changed layer includes: the Drive snapshot system
(`scripts/snapshot_manager.py`, quick/full saves, fingerprints,
latest-prev + sidecars), the session/auto-continue/stop/rollback
workflows, Tailscale serve-http exposure, emergency SSH, power-up tools,
skills and templates, HackerOne bootstrap (`scripts/bounty-session.py`),
toolchain bootstrap, live status (`scripts/session_status.py`), alerts
(`scripts/alert_notify.py`), labs registration, and deployment compose
files. Everything else (server, web, agent, db, traffic, wire, sandbox,
intercept, notify, JEPA, most skills) is upstream ARTEX, kept close to
upstream so syncs stay easy.

## 10. Syncing with upstream (how updates are integrated)

The two repos have **unrelated git histories** (this fork was re-created,
not forked), so a normal `git merge` does not work. Instead we sync by
**tree diff**:

1. `git fetch upstream main` (remote `BaaRai/ARTEX`).
2. The sync baseline is the upstream commit this repo last matched.
   Current baseline: `46ab87a8b` (2026-12-26) — see `UPSTREAM.md`.
3. Apply `git diff <baseline> upstream/main` onto this repo
   (`git apply`). Files your layer customised are merged by hand if needed
   (overlaps so far: `.github/workflows/ci.yml`, `Dockerfile`,
   `.gitignore`, `.dockerignore` — 3-way merged, custom deltas kept;
   `scripts/posture_check.py` is also locally modified). **Never sync from
   codeload tarballs** — upstream `export-ignore` drops `.github/**` and
   dotfiles from archives; use git trees (`ls-tree` blob ids) as truth.
4. Run Python tests + workflow lint, update `UPSTREAM.md` and this guide's
   appendix, commit, push, merge.

## 11. Everyday operations (short version)

- **Start:** Actions → Run ARTEX Session → Run workflow (branch `main`).
- **Stop safely:** Actions → Stop & Save, or just let it time out — it
  saves either way. Never kill the run from the GitHub UI mid-save.
- **Check health:** Drive `control/status.json` or the run summary;
  alerts fire on repeated checkpoint failures or a session ending with no
  newer snapshot.
- **Rollback:** Actions → Rollback ARTEX Snapshot → `prev` → confirm.
- **Fresh start:** only with `confirm_fresh_install=true` and no snapshot
  in Drive — this starts an empty memory.

## 12. Development basics

- Languages: Go (server/agent/db/...), TypeScript/React (`web/`), Python
  (`scripts/`, skills tooling, JEPA service).
- Python tests: `python3 scripts/posture_check_test.py`,
  `scripts/test_bounty_session.py`, `scripts/test_snapshot_manager.py`,
  `scripts/test_session_status.py`, `scripts/test_alert_notify.py`
  (plus upstream suites under `scripts/benchmark/`, `scripts/submission_review/`).
- Go and Docker builds run in CI / the image workflow; local sandboxes may
  not have Go or Docker.
- Safety rules: never commit secrets, private keys, samples, or evidence;
  only one live session at a time (global lock); keep labs untouched
  unless asked; when in doubt, roll back the pointer instead of editing
  snapshot parts by hand.

## Appendix: upstream sync of 2026-12-24 (baseline `9c5069c6` → `5f504c42`)

347 upstream commits integrated (1,114 files). Headline themes: traffic
decoy-proofing and wire/WAF-evasion hardening, egress proxy gap fixes,
agent worker resume/planner fixes, many web accessibility/UX fixes,
DB/search/asset fixes, intercept approval prompts, skills additions
(cloud, Active Directory, binary audit, electron-fuses), JEPA and
notify redactions. Full commit list:


- `5f504c42` feat(traffic): catch decoys on guessed paths and keep them out of proofs (#2174)
- `8be0e9b6` fix(egress): close host, metadata and credential gaps in the proxies (#2176)
- `bfd91f13` fix(wire): keep the connection open while reading a plain HTTP response (#2152)
- `fca1f10d` feat(skills): add cloud, Active Directory and binary audit guides (#2164)
- `f5595d67` fix(agent): explain confined Grep path limits (#2143)
- `6bd3c878` feat(skills): add offline electron-fuses hardening checker (#2029)
- `c315f083` test(server): join the startup activity-replay retry before swapping the context (#2141)
- `299b21ed` fix(agent): resume workers without repeating or losing interrupted work (#2145)
- `ca11200c` fix(api-recon): preserve cookies on empty list and keep routes same-origin (#1957)
- `9496ab2b` fix(scripts): make reset-password.sh pick the database the way the server does (#1733)
- `ad53660b` fix(server): bound a skill archive before extraction (#2098)
- `1bb7dd00` fix(intercept): read wget2 and a raw request in any command as mutating (#2101)
- `01096bc1` fix(web): fit Preferences into the available screen space (#2134)
- `5d9517fc` fix(web): keep long sheet titles clear of the close button (#2138)
- `def1cc2c` fix(web): name combobox controls and chip removal buttons (#2137)
- `c1226f33` fix(web): keep Unicode characters intact when shortening mention labels (#2136)
- `00f9c39b` fix(web): retain list markers alongside Markdown checkboxes (#2135)
- `354785b4` fix(web): keep collapsed offcanvas links out of the tab order (#2133)
- `5120e3e5` fix(web): give the 404 home link a single tab stop (#2132)
- `53808c2f` fix(web): reject malformed custom headers before saving a webhook (#2016)
- `1b8e6244` fix(web): copy the node JSON over plain HTTP too (#2127)
- `dfde78ed` fix(web): count cached input once in the daily token chart (#2116)
- `e7c72d11` fix(server): ignore a non-positive limit on the intent page (#2131)
- `125d8bd8` fix(db): do not register an IP address as a root domain (#2130)
- `24a787de` fix(server): honor a command tool timeout longer than 120 seconds (#2129)
- `4f4389f1` fix(db): match asset search values literally (#2128)
- `a7079489` fix(db): pair each tool call with its own result when ids repeat (#2125)
- `e16723c0` feat(budget): add ARTEX_BUDGET_CACHE_FACTOR to discount prompt-cache reads (#2064) (#2122)
- `f3895deb` perf(db): streamline task scope and latest activity lookups (#2112)
- `4d807de0` fix(agent): bound a bbot output.json while it is parsed (#2102)
- `d9e5ea58` fix(planner): respect persisted paused, queued and terminal task state (#2044)
- `f039ebab` fix(sandbox): free unused task networks when Docker's address pools are full (#2030)
- `5dcf8466` fix(skills): reject C1 control characters and refine script detection in homoglyph (#2140)
- `15c41850` fix(agent): do not drop a different finding as a duplicate when the proof names several paths (#2126)
- `3be59142` docs(skills): make nuclei-scan pass the proxy to nuclei (#2123)
- `6f99e14d` test(server): stabilize deadline coordination in the FIFO revival test (#2118)
- `819b5979` fix(notify): stop echoing a short credential tail as a masked-value hint (#2103)
- `d827afeb` fix(evidence): stage snapshot copies via temp file before renaming into place (#2100)
- `ffe7239b` fix(sidequestion): use llmpolicy for thinking between_tools retry detection (#2099)
- `9daf8deb` fix(llmpool): wrap lastErr with %w on Stream failover exhaustion (#2097)
- `42323377` fix(ghidra): use trimmed job ID when building request paths (#2096)
- `f9956339` fix(jepa): reject NaN and Inf threshold env values in FromEnv (#2095)
- `b750e3f2` feat: check findings against their traffic, keep client accounts from locking (#2110)
- `40936f8f` feat(agent): decide SQL injection and delays in code, probe values in batches (#2107)
- `fdd4b1a2` fix(agent): do not hand over rejected or unproven results as confirmed (#2114)
- `68bb4260` fix(sourceintel): redact password-only URL credentials and signature parameters (#2090)
- `d301438e` fix(notify): redact an address whose scheme is written in any letter case (#2091)
- `b7120f41` fix(intercept): see a method override header and a raw request line as mutating (#2094)
- `a5cba1c1` fix(db): strip default HTTP ports in normalizeURL (#2036) (#2088)
- `3549634d` fix(traffic): do not stop a time-based blind extraction as a loop (#2092)
- `dcbce537` fix(server): reconcile an archive mutation whose reply was lost (#2060)
- `8c283998` feat(intercept,web): make approval prompts action-specific with structured titles (#1940)
- `9b6ab874` feat(agent): give workers the bounded Grep tool (#2026)
- `a6c0527f` fix(chatbridge): treat equivalent blank destination values as unchanged (#2083)
- `8bd854e4` fix(jepa_service): support bracketed IPv6 ARTEX_JEPA_ADDR (#2082)
- `b74995f4` fix(intercept): clamp slice index on trailing adb shell/run-as flags (#2081)
- `1dde24df` fix(scripts): treat non-string LLM content as INVALID in posture_check (#2080)
- `de0ba4e9` fix(traffic): judge a compound credential label by its components (#2046)
- `c74069a3` fix(agent): match confined Grep filters against relative paths (#2042)
- `b2431c18` fix(db): include archived tasks in findings task filter options (#1674) (#2020)
- `5a30e0c5` fix(traffic): redact a prefixed credential label and a value after "=" (#2000)
- `a0204f86` feat(server): export OpenTelemetry spans for catalog tool calls (#1584) (#1676)
- `6b634ec6` fix(db): keep archive job accounting tied to the attempt that produced it (#2075)
- `00aae62e` fix(server): fail a report whose statistics read failed (#2072)
- `8615a612` fix(agent): bound confined Grep scanning and output (#2025)
- `f89da043` fix(intercept): show holder intent summary in lease conflicts (#1194) (#1580)
- `ef0935e0` feat(web): settings UI for the proxy pool (part 4 of 4, #545) (#1426)
- `abf2bb9a` Create per-intent workdir inside worker before exec (fixes #1370, workdir half) (#1400)
- `bdf14a1c` feat: add CWE metadata to findings (#2073)
- `01fdc076` fix(xbow_bench): create missing parent dirs and clean up temp file on write failure (#2077)
- `76f6789f` fix(benchmark): tear down drost project on deploy startup failure (#2076)
- `06d04902` fix(server): read bracketed ipv6 hosts in goal urls (#2011)
- `adf8a8fb` fix: separate CVE policy and HTTP deadlines (#2070)
- `a721b641` fix(db): keep LLM records whose wire bytes are not valid UTF-8 (#2067)
- `5b18123c` fix(notify): retry DingTalk and Feishu rate-limit replies (#2066)
- `0c0c1531` fix(intercept): do not ask approval for a curl header value next to common flags (#2065)
- `bd206690` fix(i18n): clarify Spanish authorized-use notices (#2050)
- `ae5b5248` fix(helm): update chartcheck dependencies (#2041)
- `79be7cd3` feat(mcp): add disabled AI/ML API MCP preset (#2040)
- `600c7f35` ci(ghidra): declare an explicit healthcheck for the ghidra sidecar (#1999)
- `b9ba882a` fix(db): seed visibility for library skills missing from builtinSkillVisibility (#1998)
- `e3008fa9` fix(server): promote a staged task attachment into the task's run directory (#1986)
- `88a2a1dd` fix(scripts): parse Compose .env safely in backup.sh instead of sourcing it (#1754)
- `3f82920a` (feat) verify add windows go alias (#1703)
- `d881f127` fix(guard): typed denial reason and structured suggestion on TARGET_DENIED (#1694)
- `adb07aa9` fix(intercept): scope -d and -F body flags to the clients where they send a body (#1633)
- `dcf81752` fix(release): keep fenced examples in changelog sections (#1511)
- `98f1c0b5` fix: keep /workspace writable for task containers, tie the desync hint to framing (#2068)
- `1419aa79` fix(traffic): mask the route hint segment that follows its label (#2047)
- `3b22b388` fix(server): refuse a custom HTTP tool whose url carries a credential (#2048)
- `94552d4b` feat: add exact on-demand CVE lookup (#2062)
- `4687350f` fix(server): wake the planner only when a requested scope row is approved (#2053)
- `0fa71e53` fix(server): validate every settings field before writing any (#1743)
- `465826cb` fix(sandbox): match unicode scope domains in their punycode form (#2008)
- `e3c14561` fix(server): ignore unrelated link hosts in the target fingerprint (#2012)
- `10515c8a` fix(traffic): do not let a paced udp destination block the others (#2013)
- `fb7e2ac3` fix(web): open the conversation when its first message is rejected (#2017)
- `0123dba5` fix(web): keep chat composer controls level with the text box (#2018)
- `85cd2520` fix(sandbox): make tmpfs owner and bridge isolation podman-compatible (#2032)
- `310b4a8c` fix(traffic): read a spilled response body in the passive signal scan (#2039)
- `b7d92e43` fix(notify): sign in to SMTP servers that offer only AUTH LOGIN (#2058)
- `573d0184` fix(install): stop local mode off Linux and let the Postgres port be chosen (#1637)
- `0aa8e972` fix(notify): scrub a captured credential before a message leaves the deployment (#1948)
- `de1c334b` fix(agent): refuse empty proof for capability goals, clean framed text (#2063)
- `c5534eb7` chore(deps): bump BaaRai/Norma to v0.4.15 (#2061)
- `dc8447c2` fix(db): serialize replay of each pending activity (#2002)
- `bde6ff25` perf(agent): end the planner round on the proof and attach what woke it (#2059)
- `b4d68861` feat(traffic): point Bash loops to RawHTTP and RaceHTTP (#2056)
- `ea151840` feat(agent): replay recorded endpoints under several identities (#2049)
- `7be41948` fix(server): refuse a translated form of a hard-denied browser host (#1987)
- `97d245ba` fix(db): preserve token reporting across archive and restore (#2005)
- `76c238bb` fix(server): refuse a traffic filter that cannot be applied (#2043)
- `ad9827a0` fix(intercept): let Turbo decide every target request of a call (#2031)
- `0f313225` fix(db): isolate shared-IP scope matches from other tasks (#1906)
- `62577241` fix(db): bound the startup database connect so an unreachable host fails instead of hanging (#1966)
- `ff325da4` fix(web): refuse to save a notification channel with an invalid task or asset id (#1953)
- `ffca91cc` feat(traffic): stop sterile path sweeps and back off on rate limits (#2045)
- `aa54af8e` fix(server): answer 400 when a task template names a missing category (#1995)
- `a227b401` fix(server): keep multi-line frontmatter when editing skill metadata (#2007)
- `13d48562` fix(agent): do not read url digits as the http status (#2009)
- `36a2284d` fix(db): reject out-of-range integers in the asset search (#2010)
- `902cc3d9` fix(server): wake the planner when a scope approval is granted (#1690) (#2021)
- `fc9d8feb` fix(db): baseline control traffic cannot prove a finding (#1971)
- `e6f60525` fix(sandbox): tell a policy refusal apart from a proxy failure (#1983)
- `c3f4b554` fix(agent): hold the planner to its role with a tool hook (#2033)
- `1a42d611` fix(intercept): store approval rows for payloads with NUL bytes (#2004)
- `a0c53aed` refactor: remove duplicated and unused Go code (#1939)
- `eb42d198` fix(web): keep a conversation's unsent draft and stop restoring sent content (#1984)
- `21f40896` perf(sandbox): reap idle worker containers for paused tasks (#1981)
- `bebbab39` perf(agent): read nodes and trace steps in batches (#2001)
- `2338f72f` fix(web): disable file uploads while creating a task (#1979)
- `4e8aee3d` feat(skills): add homoglyph test-vector generator (#1777) (#1978)
- `d6055a4e` fix(intercept): read a bundled or attached interpreter payload flag (#1878)
- `b764b86f` test(chatbridge): build credential fixtures at runtime so scanners stay quiet (#1982)
- `9657aabb` fix(server,traffic): stop only the intent that loops on an endpoint (#1996)
- `202f4a33` fix(api-recon): track bundle length and parse fallback userRouteAuth objects (#1956)
- `dfe40323` fix(web): clear inline-create refs synchronously to prevent duplicate creates (#1958)
- `dc2d5287` fix(web): correct Turbo default copy from off to on across UI and locales (#1959)
- `badbdc0c` fix(web): preserve quoted and spaced stdio MCP args across edit/save (#1960)
- `86683177` fix(web): replace literal NUL bytes in exploration-graph.tsx with \0 escapes (#1961)
- `663e5116` fix(db): make technology!= exclude by the same match as technology= (#1965)
- `505d2f13` fix(scan-ingest): do not invent a response status a scanner never gave (#1946)
- `f01e246b` fix(notify): refuse a translated form of a blocked delivery address (#1949)
- `cf5a6ead` fix(scripts): resolve relative paths before rotate-secrets.sh changes directory (#1954)
- `604861e3` fix(enrich): record the real page size when a probe hits its read cap (#1964)
- `3bab04a7` fix(sandbox): create the per-intent workdir inside the worker before chdir (#1970)
- `c177567a` feat(intercept,server,agent): wake the planner when a target request is decided (#1973)
- `04fc27cd` fix(agent,server): give the planner a run budget so a stalled provider cannot hang a round (#1955)
- `9e8632e9` fix(agent): ignore the default port in the finding fingerprint host (#1745)
- `f4262bee` feat(web): provide active writing direction to Radix primitives (#1674) (#1677)
- `8c783f56` fix(traffic): redact a secret written as "name: value" (#1899)
- `72e2e079` fix(wire): parse chunked framing the way a strict peer parses it (#1900)
- `f72dd7bb` fix(agent,db): close coverage cells only on recorded proof, per HTTP method (#1950)
- `299b7894` feat(notify): add a LINE notification channel (#1778)
- `42d950b3` feat(web): link node to session log (#1770)
- `d928e449` fix(scripts): harden submission review JSON parsing and stdin output handling (#1901)
- `2744e3bd` fix(db): match keyword searches literally (#1776)
- `ff4c3209` fix(security): block browser MCP file paths, harden argv denylist/unwrapping, and add RawHTTP vhost hint (#1944)
- `3d906abe` fix(chatbridge): mask a URL credential that holds # or ? (#1870)
- `a4d19bf5` fix(sandbox): refuse the 6to4 form of a metadata address (#1920)
- `659bfc0e` fix(agent): give a finding chain a place in the unlocked_chains window (#1943)
- `8e50f183` fix(agent): keep the decisions of a task beyond its 500 newest facts (#1941)
- `c02f5a36` fix(intercept): exempt a task's own egress proxy by its address (#1140) (#1812)
- `a57d631c` fix(sandbox): share the panel's skills with sandbox workers (#1813)
- `7e85ff8b` fix(notify,mcphttp,sandbox): refuse the metadata endpoints from one shared list (#1882)
- `4b5b9c3f` fix(server): validate every patch finding field before writing (#1884)
- `99e0cc32` fix(ci): reject two open pull requests that add the same migration version (#1905)
- `2ebe207e` test(intercept): pin the version-suffix rules of argvProgramName (#1919)
- `5cead415` fix(nmap): report closed ports from SOCKS5 reply codes (#1929)
- `9024918b` fix(intercept): refuse every metadata endpoint as a target exemption (#1936)
- `6cdae470` test(server): use reserved example domains in egress denial fixtures (#1937)
- `fef820e2` fix(web): correct the Brave web search wording in settings (#1938)
- `6924fc88` fix(egress): pause host for Retry-After beyond MaxDelay (#1877)
- `19f0cf2a` fix(server): skip ipv4 matches that prefix a host name (#1889)
- `00ef0ba3` fix(wire,intercept): ignore placeholder sibling modes in RawHTTP validation (#1893)
- `fee84d10` fix(server,traffic): keep steer_work from canceling write-back tools and honor 4xx/5xx error oracles (#1935)
- `2ddb1e96` fix(web): wrap long archive errors in the Archived tasks table (#1922)
- `167a7889` fix(server): refuse the ECS metadata endpoint on a DNSLog dial (#1923)
- `55cbf351` fix(web): show HTTP packet copy confirmation only for the current packet (#1925)
- `f922e887` fix(web): handle invalid timestamps and durations in display formatters (#1927)
- `8ffb0d98` fix(web): name the edit and delete buttons in intercept rules (#1928)
- `4121fd14` fix(web): connect agent trigger policy labels to their dropdowns (#1930)
- `03013edd` fix(web): give the browser toolbar controls accessible names (#1931)
- `ed2e869b` test(hookvm): cover every documented stdlib function (#1932)
- `f181ee96` test(db): cover validUsername's store-side limits (#1933)
- `1a17664c` feat(agent): chain more finding classes and follow chains given by steer_work (#1934)
- `3657df56` feat(agent): checkpoint exhausted intents and hide finished checkpoints (#1926)
- `2054d8b6` fix(server,agent): exempt structured wire tools from stagnation, align traffic binding hints, deduplicate held capabilities (#1924)
- `535ce40a` fix(guard): record the hex and paste input of shell_send and the Monitor command in the audit log (#1822)
- `868fba6c` fix(sidequestion): leave rounding margin when sizing summary chunks (#1892)
- `51067a30` fix(agent): accept trailing full stop after matched host (#1894)
- `1968d1e9` fix(agent): trim slash before ollama endpoint suffix (#1898)
- `bfc15f96` fix(server): keep custom tool numeric parameters exact (#1903)
- `4f9a8c49` fix(report): reindent body headings to correct hierarchy in combined exports (#1904)
- `412c4ba8` test(sandbox): fix ADB filter missing-serial connection reset race (#1911)
- `89dbea7d` fix(notify): measure Telegram limits in UTF-16 code units (#1915)
- `6718c853` fix(web): keep asset search suggestions out of quoted values (#1908)
- `428c8e0a` fix(web): copy approval details over plain HTTP (#1909)
- `e646dc50` fix(web): name the page buttons in traffic and assets (#1913)
- `e3813abb` fix(web): show the chat bridge poll time in the selected language (#1914)
- `5b2c0d6a` fix(i18n): translate the remaining English strings in pt-BR (#1917)
- `b9ab6a62` fix(traffic): strip a credential whose password carries a slash (#1897)
- `3ca7ef5f` test(wire): pin what h2_single_packet refuses before it dials (#1902)
- `8bb3ddeb` feat(agent): compute exploit chains from what workers grant (#1912)
- `a313d6eb` feat(traffic,server): scope headless browser capture by task (#1888)
- `4aa31b61` fix(agent): make unlocked_chains usable by the planner (#1907)
- `bd4c3f9a` feat(oob,traffic,agent): add task-scoped OOB callback correlation (#1891)
- `d37faf47` feat(wire,agent): add deterministic WAF protocol differential probe (#1883)
- `de501134` fix(agent): keep the traffic of a report refused as a duplicate (#1896)
- `6f72aa64` fix(agent): apply the stated 120 s default to sandboxed Bash (#1887)
- `bb405ed1` fix(server): do not pause an intent on ask_operator in Turbo mode (#1890)
- `b46b2ce1` fix(sandbox): report a replaced worker as its own error (#1895)
- `62872747` fix(extension): capture redirect hops instead of overwriting them (#1875)
- `a33aa623` fix(mcphttp): refuse the cloud metadata endpoints the proxy already refuses (#1880)
- `fa1f8bcc` fix(intercept): consume a double-dash short option's value in lwp par… (#1879)
- `d44ef49a` fix(intercept): take the mutation lease for PHP, Ruby and Perl HTTP one-liners (#1853)
- `7d3b5aa1` feat(upload): add bounded parallel chunked upload path (#1672)
- `5df1745b` perf(db): drop unused and redundant indexes (#1760) (#1761)
- `25dd6f99` fix(sandbox): keep exec output streams on Docker Engine 29 (#1705)
- `5104e78b` fix(server): skip sockets and FIFOs in the startup permission walk (#1661)
- `2fc2c7f7` fix(db): decode runes when splitting asset dsl tokens (#1885)
- `ab27718c` feat(intercept): let a target approval also grant task egress (#1501)
- `07a661f1` refactor(web): findings on TanStack Query (#1313)
- `d1421cd1` feat(sandbox): record and review task filesystem access requests (#1506)
- `dd2f4e12` perf(agent): make worker trace search summary-first (#1856) (#1857)
- `d4e20fe5` fix(report): keep a finding name on its heading line (#1861)
- `12a4eee6` fix(agent): read a finding's endpoint path from the asset host's URL (#1866)
- `0c93acae` fix(report): keep a report body's text past an invalid byte (#1867)
- `2745ef19` fix(config): mask the fragment that carries the tail of a password (#1869)
- `69600add` fix(bench): handle unpublished exposed ports in drost container_host_port (#1872)
- `bfbbfeec` feat(server): read model limits from a nested limit object (#1873)
- `a1c023cc` fix(server,skills): match ScopeSentry MCP case-insensitively across Asset Sync and skills (#1871)
- `b4449376` fix(intercept): take the mutation lease for libwww-perl HTTP clients (#1855)
- `73fb74de` fix(intercept): take the mutation lease for find -exec and parallel children (#1854)
- `4ae64e6d` fix(server): a callback receipt or a beacon cannot verify a finding (#1106)
- `a17b4c09` docs: add Indonesian README and INSTALL translations (#1845)
- `16e4e034` docs(deploy): install guide for the Helm chart (#1779)
- `23573552` fix(install): use the Desktop overlay on Windows (#1636)
- `f9e6920c` fix(traffic): verify HTTPS global egress proxy TLS by default (#1685)
- `6f3ee839` fix(sandbox): drop Connection: close from the exec start upgrade (#1768)
- `3e6ca675` fix(notify): back off every cut fragment, not only the last one (#1864)
- `781e3256` fix(web): preserve preset colors across CSS selector quote styles (#1852)
- `3dea8787` fix(web): show copy confirmation only for the current text (#1851)
- `4983b193` fix(web): keep Retry visible beside long load errors (#1850)
- `773c12d1` fix(web): return focus to the profile button on Preferences Escape (#1849)
- `cef5527b` fix(web): connect notification channel labels to their dropdowns (#1848)
- `0943f12d` fix(web): expose the active dashboard chart controls (#1847)
- `fc1d4044` feat(memory): allow Dreamer passes for completed tasks (#1714)
- `56e6f802` feat(llm): allow per-profile overrides for response timeouts (#1565) (#1566)
- `4134e5f6` fix(db): do not treat pip ~= as a local path (#1525)
- `cbdf9e14` feat(worker): add a worker-side tool availability block to the worker prompt (#1630)
- `619fa8ab` feat(server): allow configured frame ancestors for embedding (#1721)
- `ae2cf9bb` fix(agent): log aborted compaction batches with reason (#1654) (#1656)
- `c235ff32` fix(db): bound consecutive static-blocker planning waits (#1652)
- `2e130305` fix(web): keep progress bar values and visual fill in sync (#1644)
- `badf04d6` fix(web): use logical CSS utilities for RTL support (#1569)
- `1f3d0d58` feat(agent,server): propagate verified scopes on debrief claims and add frontier completeness gate (#1858)
- `3bd159f7` feat(traffic): quarantine inline deception route traps (#1859)
- `f7380669` test(server): fix bootstrap park race in queued resume_planning test (#1844)
- `e8227e1d` fix(web): keep dialog titles clear of the close button (#1843)
- `3753e223` fix(web): close the mobile sidebar on route changes (#1842)
- `82adc2f1` fix(web): match current sidebar links in static exports (#1841)
- `77561229` fix(web): fit the Terms agreement button on small screens (#1840)
- `06577885` fix(web): give the delivery log filters accessible names (#1839)
- `63ab6ead` fix(web): count today once in dashboard chart ranges (#1838)
- `2a8a620c` feat(agent): scope negative facts and compact planner history (#1846)
- `6519b6ed` fix(db): create tasks and their credentials in one transaction (#1651)
- `f7f350f6` feat(planner): escalate unconsumed causal leads into wire verification (#1837)
- `1df62567` test(traffic): keep the minute noise report from resetting the counters the pacing test reads (#1803)
- `192489e7` fix(traffic): report an origin close on a fingerprint request instead of the proxy's 502 (#1820)
- `b01bf28a` fix(server): set 0755 permissions on uploaded skill directories (#1818)
- `a10d2396` fix(web): keep table page numbers visible in narrow layouts (#1835)
- `53bf387d` fix(web): wrap long words and links in Markdown previews (#1834)
- `c876463a` fix(web): reject duplicate keys in locale dictionaries (#1833)
- `0ce45a0c` fix(web): resolve the monospace font on the root element (#1832)
- `699f84ac` fix(web): round notification backlog hours consistently at midpoints (#1831)
- `b870b7de` fix(web): focus textareas when clicking an input group add-on (#1830)
- `78340cb7` deps(actions): bump softprops/action-gh-release from 3.0.5 to 3.0.6 (#1829)
- `ce2380ab` fix(traffic,jepa,wire): reduce causal noise and gate JEPA recording when off (#1826)
- `521e0121` ci(release): verify published image binaries match each platform (#1458) (#1678)
- `e4b300d0` fix(agent): publish record_fact asset ID union as anyOf-only schema (#1660) (#1675)
- `33eb7dcd` fix(api-recon): fix URL extraction and auth neutralization regexes in preload.js (#1759)
- `89cdce84` fix(engine): exhaust empty worker completions (#1819)
- `772c6176` perf(web): load only the active locale's dictionary (#1643)
- `f851811f` fix(planner): direct scheduled waits through not_before (#1653) (#1655)
- `314e1d9e` perf(db): rewrite high-frequency task scope and coverage queries (#1669) (#1671)
- `dbd06099` fix(api-recon): write recon script output files as UTF-8 (#1476)
- `cd7b7dda` test(wire,server): fix accept WaitGroup race and queued task concurrency flake (#1824)
- `b6eb1359` feat(traffic): add passive causal MITM signals and topology (#1817)
- `10cd3e4d` feat(wire,agent): add race rounds and compiled desync probes (#1816)
- `11bb7cac` feat(traffic,agent): preempt stagnant Bash loops at the recording proxy (#1815)
- `9bda0b85` fix(intercept): score the paste and hex input of shell_send (#1739)
- `ab066dec` feat(server,db): seed exact-host operator scope from task goal (#1811)
- `9a96b4ac` fix(install,update): accept Docker Desktop's named pipe on Windows (#1635)
- `593ea261` fix(server): skip hard-linked files in run-dir sharing instead of aborting startup (#1634)
- `b9c1585b` fix(notify): keep the ellipsis when TruncateHTML backs off a cut tag or entity (#1798)
- `d24a9f29` fix(web): show 1min instead of 60s for a retry interval just under a minute (#1799)
- `0dcc2da5` fix(server): measure the goal length floor in characters, not bytes (#1807)
- `0f69c4af` fix(web): read theme preset metadata from CSS comments (#1650)
- `59aaa62b` fix(web): keep the sticky navbar anchored to the page (#1649)
- `bce36400` fix(web): expose the active sidebar state on the toggle (#1648)
- `df335955` fix(web): finish scrolling to the end when content grows during the animation (#1647)
- `c6d5768f` fix(web): reset search on shortcut close and respect focused editors (#1646)
- `0700e875` fix(web): match toast descriptions to the selected app theme (#1645)
- `0c9bb132` fix(notify): preserve Telegram links when truncating long messages (#1765)
- `f8eaa1eb` fix(db): enforce notification attempt limits after lease expiry (#1781)
- `56d383ab` fix(db): Turbo approves task scope only inside the operator's scope (#1696)
- `d87630e9` ci: use runner-preinstalled PostgreSQL instead of container pulls (#1809)
- `c60d8e83` feat(settings): traffic capture and agent traffic binding on by default (#1673)
- `f10f2ee6` fix(agent): ask a worker out of budget for a checkpoint (#1641)
- `1c5ddfc1` fix(jepa): add circuit-breaker hysteresis and separate skip metrics (#1794)
- `95c5cea7` fix(traffic,jepa,agent): harden target health, calibrate JEPA holds, and require RaceHTTP (#1785)
- `9e2ae23e` docs(env): document ARTEX_LLM_API_KEY and ARTEX_LLM_CUSTOM_HEADERS (#1591)
- `1f3744f5` fix(server): report the browser MCP sync when toggling traffic capture (#1665)
- `fef36fd2` fix(i18n): use the French ellipsis in the fr dictionary (#1699)
- `5df876a5` docs(install): explain the empty ARTEX_RUNNER_TOKEN and add PowerShell steps (#1704)
- `fa17f7b4` fix(server): refresh the task company filter after scope edits (#1730)
- `e56b8db9` fix(web): round the notify backlog age before picking its unit (#1737)
- `6eb98c27` fix(notify): count and slice MaskedValue hints by runes (#1758)
- `3993208a` fix(traffic): use authority-anchored port filtering in AISurface and ObjectFlow (#1683)
- `1d6c03a1` fix(db): require a negative control for conclusive retest verdicts (#1708)
- `935d30f4` fix(traffic): match traffic filters and host delete literally (#1741)
- `5feafba3` fix(enrich): keep probed page titles valid for PostgreSQL (#1735)
- `60af5363` fix(server): retain fallback fingerprint probe traffic (#1710)
- `c3a47221` fix(agent): truncate Ghidra tool JSON and triage error lines on UTF-8 rune boundaries (#1711)
- `f05b514c` fix(agent,db): address review follow-ups for source frontier, reassessment, and negation audit (#1788)
- `22b38cd2` feat(agent): preserve verified state constraints and prior debriefs in worker projection (#1729)
- `9dcdc944` fix(server): keep a task open while an intent waits for the operator (#1748)
- `be62c09f` fix(agent): match bracketed IPv6 URLs in finding fingerprint (#1752) (#1753)
- `35fde92e` fix(agent): read bracketed IPv6 hosts in probe URLs (#1751)
- `5a7f421d` fix(wire): keep final chunk start when chunked trailer is incomplete (#1755)
- `ea0b0afc` fix(traffic): bind EventCurrent to the active stagnation streak (#1756)
- `4654a2ba` fix(agent): update direction host when an earlier intent ID is seen (#1757)
- `a09eb431` fix(server): stop only intents naming the whole old host on retarget (#1763)
- `36788740` fix(server): enforce task archive restore limits during packing (#1771)
- `5b31bb06` fix(server): catch up slow log streams from the retained ring (#1772)
- `25bf046d` feat(agent): audit and scope-qualify universal negation claims on state writes (#1728)
- `89fca03d` feat(agent): detect planner fixation and shallow-switching to trigger hypothesis reassessment (#1727)
- `56b5c921` feat(agent,sourceintel): add grey-box web source surface ingestion and frontier seeding (#1724)
- `6ce86fa8` feat(budget): enforce task and intent cost cap from LLM profile pricing (#1723)
- `2da648a8` fix(tools,traffic,db): unblock goal-mode stagnation, open raw wire framing, isolate company assets (#1767)
- `5265fc16` feat(agent): add falsification debrief contract and planner guidance (#1718)
- `168fa124` feat(tools): add RawHTTP and RaceHTTP wire tools (#1717)
- `7777eef7` feat(traffic): add progress-gated stagnation detector (#1716)
- `5504a1be` feat(jepa): add opt-in gated residual predictor (#1715)
- `e097dbbc` fix(jepa): filter generic new-route noise and buffer transition archive (#1700)
- `dda63704` chore(postgres): smooth checkpoint disk writes (#1701)


## Appendix: upstream sync of 2026-12-26 (baseline `5f504c42` → `46ab87a8b`)

103 upstream commits integrated (508 files: 339 modified, 169 added,
0 deleted). Headline themes: intercept fail-closed hardening (tmux/find/
flock/lwp-request matching), agent capabilities (py_exec persistent
interpreter, stall escalation + dead-end memory, JSON-contract probing,
per-host attack state, variant sweeping, CTF mode), findings clean-room
re-verification, sandbox upstream proxy + Kubernetes capture chain,
planner passive signals, Ghidra/Dreamer completion, web accessibility
labels, dependency digest bumps. Hand-merges: `.github/workflows/ci.yml`,
`Dockerfile`, `.gitignore`, `.dockerignore` (see `UPSTREAM.md`).
Full commit list:

- `3c7e47222` feat(engine): stop work on hosts that ban this client (#2175)
- `78c11bb3b` fix(traffic): bound the bodies the stagnation tracker keeps (#2177)
- `520579775` fix(sidequestion): count replayed thinking payloads in the input estimate (#2144)
- `f95dfe9dd` fix(server): remove the temporary files of a workspace upload (#2146)
- `e8da3386d` fix(chatbridge): mask a credential that contains another one whole (#2147)
- `4ae5c8bc2` fix(enrich): decode page titles from the declared charset (#2148)
- `d43c5e29b` fix(hookvm): check the size of json.Marshal before it runs (#2149)
- `9008d477c` fix(traffic): import WebSocket entries from a HAR (#2151)
- `9e7892eab` fix(server): validate finite in-range triageMinConfidence values (#2155)
- `cc55cf484` fix(server): honor explicit gzip q=0 over wildcard and case-insensitive q-params in Accept-Encoding (#2156)
- `5fd9f476d` fix(release): respect Markdown heading spacing in changelog sections (#2157)
- `1a099709b` fix(exportverify): accept io.EOF on full tail read in preflight (#2165)
- `a25ca53c8` fix(mcphttp): parse SSE Content-Type media type case-insensitively (#2166)
- `86ec5e003` fix(compose): pass stateful guard, lease TTL and task extra hosts (#2169)
- `f64e41681` fix: ignore .env variants in git and Docker builds (#2170)
- `ae78eb4ee` test(compose): render documented overlays in CI (#2172)
- `aad7e64aa` feat(agent): sweep variants of confirmed findings and measure the source read (#2183)
- `ffa8a89ae` feat(agent): probe JSON contracts, steady timing checks and coverage epochs (#2182)
- `637bdd63f` feat(agent): add headless_renderer chain rule for server-side renderers (#2191)
- `9fcfc19e7` feat(findings): clean-room re-verification, better duplicate proofs and report checks (#2184)
- `8586e5c6b` Keep restored blob directories private and omit rendered Compose config from test logs (#2186)
- `636fd9d44` fix(intercept): keep the resolver cache to a bound (#2192)
- `ae4169ff2` fix(server): parse Authorization Bearer scheme case-insensitively (#2196)
- `693787d7b` fix(jepa): accept io.EOF on full ReadAt in trimIncompleteArchiveTail (#2197)
- `24651a5a0` fix(i18n): catch broken formatting spans in translations (#2158)
- `3b5312546` fix(web): keep long confirmation dialogs within the viewport (#2159)
- `e3af77845` fix(agent): correct probe_body_contract labels and epoch resets (#2203)
- `45c546cef` fix(web): distinguish selected preferences in dark Brutalist (#2161)
- `2fafadcec` fix(web): restore other preferences when one appearance cookie is malformed (#2162)
- `6ea633896` fix(web): keep footnote links within their Markdown document (#2163)
- `704b0a91f` fix(extension): add popup language, title and announced errors (#2171)
- `42e232c91` docs(readme): create server/webui before copying the frontend build (#2178)
- `9737b1342` fix(web): label LLM records toolbar and pagination controls (#2179)
- `e57141cee` fix(web): label commands controls (#2180)
- `2b75559ca` fix(web): keep long popover lists scrollable within the viewport (#2160)
- `fbcf8cb44` fix(sandbox): keep the Host header of plain-HTTP requests (#2202)
- `377ec3835` fix(server): report a failed script tool as an error (#2205)
- `b0ec91c84` fix(agent): ingest nmap results of host name targets (#2206)
- `d2caa8d86` fix(mcphttp): open a new session when the server drops the old one (#2207)
- `a0d18df4a` Docs/add ja ru translations (#2208)
- `df89e5ee9` feat(sandbox): support HTTP(S) traffic capture chain in the Kubernetes backend (#2181) (#2209)
- `e8d537d29` fix(compose): forward documented panel env vars that Compose silently dropped (#2210)
- `a6fd7c005` fix(web): label findings filter and sort selects (#2211)
- `93e89900f` fix(web): label traffic filter controls (#2212)
- `c94126732` fix(web): label chat composer controls (#2213)
- `2da1831d9` fix(ci): restrict workflow permissions (#2214)
- `4e3a5b2b4` fix(ci): restrict Dependabot egress (#2215)
- `62279c670` fix(dreamer): reserve reflection budget for JSON output (#2216)
- `dd68b841e` fix(docker): fail closed on architecture mismatch in Dockerfile.worker (#2217)
- `ee5576913` docs(android): document the android_apk profile, surface extractor and device workflow (#2220)
- `339f19819` feat(tasks): opt-in ctf mode, faster planner wake-up and shared task files (#2231)
- `9bda9b8b7` fix(intercept): match every command in tmux command strings (#2248) (#2259)
- `d009ec174` fix(intercept): fail closed on attached lwp-request method variables (#2252) (#2258)
- `56c943681` fix(intercept): track escapes when a one-liner prints before a mutating call (#2256)
- `92b7b7f16` fix(intercept): check every find exec clause for a mutating child (#2247)
- `008257614` fix(intercept): fail closed on unknown flock options and add missing flags (#2243) (#2245)
- `fb58456aa` fix(evidence): use portable syncDir so blob writes work on Windows (#2240)
- `22b221dc1` fix(jepa): truncate archives via a write handle so recovery works on Windows (#2239)
- `17f0b6209` test(agent): make fakeToolPATH executable-detectable on Windows (#2238)
- `667301059` fix(db): keep the retest history of findings in task archives (#2236)
- `49e436acb` fix(agent): report an error sent inside an OpenAI-format stream (#2235)
- `a929e9b39` fix(traffic): show compressed responses as text in the console (#2233)
- `95cfe4cea` fix(extension): capture Cookie and Set-Cookie headers (#2232)
- `9140c0884` deps(docker): bump python from `44cf179` to `632b142` (#2230)
- `a2e47a6ac` deps(docker): bump golang from `3b99e9a` to `d82c8c8` (#2229)
- `76062c95a` deps(actions): bump softprops/action-gh-release from 3.0.6 to 3.1.0 (#2228)
- `1856eb6c6` deps(docker): bump debian from `e67eeea` to `8fc2319` (#2227)
- `123a39336` deps(docker): bump node from `bb1bfa8` to `c88745c` (#2226)
- `ea5f8128f` deps(docker): bump alpine from 3.20 to 3.25 in /egress-guard (#2225)
- `aaf8b4327` fix(dreamer): break meta-advice feedback loop (#2223)
- `2f438ced9` fix(sandbox): parse Authorization Bearer scheme case-insensitively (#2218)
- `71a6db5b7` fix(server): reject empty hostname and non-origin components in Origin matching (#2195)
- `b3ac99bcb` docs: explain ARTEX LLM data retention (#2057)
- `3f7639941` feat(agent): add py_exec, a persistent Python interpreter for workers (#2253)
- `adb6f524a` feat(server): add stall escalation, a memory of dead ends and a bootstrap grace (#2255)
- `389ee96bd` fix(agent): read saved tool output and long lines, keep operator tools in tool RAG (#2254)
- `abd3de2fb` feat(agent): keep a per-host attack state and reserve planner slots for recorded facts (#2275)
- `256e94aef` feat(sandbox): upstream proxy for task egress and a launcher that catches early stops (#2277)
- `c14585509` feat(agent): offer flaws in the source as leads to confirm on live routes (#2276)
- `707d37ced` perf: defer specialised tools, connect gated MCP servers late, batch traffic commits (#2310)
- `ffd7c98e9` feat(traffic): keep the planner's passive signals per task and read stream messages (#2309)
- `5bac165cc` fix(agent): finish the Ghidra tools, Dreamer, quote verification and stall escalation (#2311)
- `fbfc2a99f` chore(github): document maintainer edits, skip PR changelog edits, and label stale PRs (#2322)
- `094c3e68d` docs(readme): add a downloads badge (#2300)
- `94ac3d100` fix(web): give TableHead a default scope="col" (#2292)
- `f52da5da2` fix(web): render CommandDialog title and description inside DialogContent (#2271)
- `25208c273` fix(web): keep header names such as constructor in the traffic hooks panel (#2266)
- `2b6d5354b` fix(web): keep unsaved settings inputs when another setting is saved (#2297)
- `56d116000` feat(web): show an archived task overview (#2315)
- `d0a60d962` perf(server,web): count waiting approvals without loading them (#2269)
- `49f118385`  fix(llm): support container host gateway addresses for allowlisted model endpoints (#2313)
- `3b63cd394` fix(agent): reserved Bedrock gateway headers cannot be aliased with _ or . (#2288)
- `6fdbb36bf` fix(agent): clarify confined file path refusal guidance (#2280)
- `95c38ac37` fix(browser): ignore Chromium D-Bus stderr noise (#2285)
- `4520efe52` fix(server): bind the HTTP port before opening the stores (#2293)
- `fe3a158a8` fix(server): close a slow activity stream instead of skipping events (#2295)
- `f4b2544c0` perf(server): do not resolve the agents of an idle task on every worker tick (#2298)
- `1b4cb7a68` fix(coverage): write discovery coverage atomically and report all field limits (#2278)
- `6f19cbac9` fix(notify): omit oversized Slack footer links so messages stay within limit (#2272)
- `456697292` feat(mcp): add artex_list_finding_retests and artex_list_active_retests tools (#2304)
- `a64c00909` fix(mcphttp): return the text of embedded resources (#2264)
- `6d1a58dfe` fix(sourceintel): do not escape backslash inside Go raw backtick strings (#2306)
- `46ab87a8b` fix(egress-guard): remove a leftover bootstrap deny in every mode (#2265)
