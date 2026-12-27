# HackerOne bounty-rate playbook (working plan)

Objective: increase accepted bounty reports, not raw finding count. Optimize the
funnel: candidate -> independently verified -> unique -> report-ready -> submitted
-> triaged/accepted/bountied.

## Implemented in the H1 tool (Phase 1)
- `h1.py` now paginates `programs`, `scopes`, and `my_reports` (up to 10×100 rows)
  instead of silently truncating at the first 100.
- `scope_check` parses host/URL/port/path, wildcard domains, and IP/CIDR scope
  entries; returns `in_scope`, `eligible_in_scope`, per-match `match_reason`,
  `eligible_for_bounty`, `max_severity`, and scope instructions. Always verify
  policy exclusions before acting; structured scopes are not the whole policy.
- `policy` returns the latest policy text plus the program's
  `submission_requirements` when exposed.
- New action `validate` / `validate_submission`: checks title, body, impact,
  severity enum, weakness/scope id types, body length, placeholders, unredacted
  Authorization/Cookie warnings, and verifies `structured_scope_id` belongs to the
  program and is eligible for submission.
- `submit` now runs the same validation; `confirm=true` refuses invalid payloads
  unless `force=true`. Dry-run remains the default.
- `my_reports` includes report URL; `hacktivity` includes `bounty_amount` when
  the API returns it.
- Added `scope_diff`: persists per-program structured-scope snapshots under
  `/app/data/h1_work/scope_snapshots/<handle>.json` and reports added/removed/
  changed scope entries — the watcher primitive for new in-scope assets.
- Added `sync_reports`: persists `my_reports` state under
  `/app/data/h1_work/reports_state.json` and reports new/changed/removed reports
  with state/severity diffs — the outcome-feedback primitive.
- Added guarded submission queue actions:
  - `queue_submit` validates and stores a report-ready candidate in
    `/app/data/h1_work/submit_queue.json` (dedupes by fingerprint/finding id +
    handle + scope + title).
  - `auto_submit` processes pending candidates only when
    `/app/data/h1_work/auto_submit_policy.json` is enabled for the program,
    severity ≥ program threshold, class not excluded, daily cap not exceeded,
    and caller passes `confirm=true` + `dry_run=false`. Default is dry-run.
  - `submissions` shows the audit log and pending queue.
  - Policy shape: `{"enabled": true, "require_program_config": true,
    "global_daily_cap": 3, "defaults": {"min_severity": "medium",
    "daily_cap": 2, "exclude_classes": ["self-xss"]}, "programs":
    {"<handle>": {"enabled": true, "min_severity": "high",
    "daily_cap": 1, "exclude_classes": ["xss"]}}}`. Keep disabled until reports
    have been validated in dry-run and the user explicitly approves.
- New skills installed each session: `h1-program-rubric`,
  `h1-duplicate-hunter`, `h1-report-quality`; new template:
  `H1 Program Intake + Hypothesis Ranking`; backlog template updated for H1
  validation/dry-run.

## Hunting loop to enforce
1. **Program intake:** fetch program + policy + submission_requirements + scopes;
   write eligible scope ids, max severity, banned techniques and rate limits into
   task constraints.
2. **Hypothesis ranking:** rank 5-10 concrete hypotheses by expected value:
   sensitive data / write actions / money / multi-tenant object IDs / auth
   boundaries / admin-export-integration endpoints / recent features.
   Prefer IDOR/BOLA, auth/JWT/session, GraphQL authz, business-logic races,
   SSRF/OOB (when interactsh configured), cache deception, mobile API authz,
   secret leakage with live proof.
3. **Deterministic probes first:** access_matrix, jwt_lab, param_miner,
   graphql_probe, cache_probe, race_probe, bypass_403, js_secrets; compact diffs
   only to the model.
4. **Verification gate:** retester reproduces from a clean context with fresh
   recorded traffic, negative control and state read-back; binds evidence;
   rejects low-value classes early.
5. **Dedupe gate:** local fingerprint host+path+root cause; check `my_reports`;
   query disclosed hacktivity; merge duplicates into one finding.
6. **Report quality gate:** structured H1 report with exact evidence, redaction,
   conservative CVSS/severity, CWE, scope id; run `h1 validate` + dry-run submit.
7. **Submission + outcome sync:** explicit approval (or per-program policy)
   before confirm=true; store H1 report id/url on the finding; sync `my_reports`
   outcomes (submitted/triaged/accepted/rejected/duplicate) into lessons.

## Next phases
- Program config in Drive (`h1_programs.json`): handles, auto-submit mode
  (off/dry-run/verified-threshold), severity threshold, daily cap, excluded
  classes.
- Scope-diff watcher that creates a recon task when in-scope assets change.
- Outcome feedback into ARTEX RSI lessons per program/bug class; adjust priority
  and report templates from accepted/informative/duplicate results.
- Optional auto-submit worker with idempotency (one submission per finding),
  kill switch, cap, and full audit trail.

## External prerequisites (still manual)
- Numes/LLM provider configuration for ARTEX bootstrap.
- DNSLog/interactsh server+token for blind OOB proofs.
- Rotating egress proxy pool.
- Notification webhook/Telegram for findings, submissions, triager replies.


## First container audit notes (program `eternal`, 2026-12-19)
- Program: `eternal` (public_mode, submissions open, bounties on); 25 structured
  scopes, 11 bounty-eligible wildcards with `max_severity=critical`; all 18
  current finding assets match bounty-eligible wildcards (`*.grofers.com`,
  `*.zomans.com`, `*.zomato.com`, `*.hyperpure.com`). Program policy requires the
  `X-Hackerone` request header and forbids DoS/high-volume scans; excludes
  rate-limit/version/headers/self-XSS/open-redirect-only/user-enumeration/
  Google-Maps-key reports; leaked-credential band $50-$150.
- Backlog snapshot: 23 tasks (12 done, 11 created/paused); 18 accessible
  findings (ids 70-87), all pending/unverified/report_state=none; 4 high,
  8 medium, 6 low; 0 retests; traffic bindings exist for 13 findings and none
  for the 5 QZ-key findings (82-85, 87). `/api/exploration/findings/stats`
  over-counts total=87; actual DB/table/list/export all show 18.
- Duplicate root causes: A QZ Tray private key/cert (82,83,84,85,87); B unauth
  WMS `/api/get-stores` (72,73,74,75,76,79); C unauth WMS
  `/api/v2/search-pos-master` (80,81); D source maps/API key (70,77);
  E reflected JSON XSS (71); F account-existence oracle (78); G OAuth
  redirect_uri validation (86).
- Live verification: QZ private key + local.yml on `che2-phoenix-retail.grofers.com`
  returned 200 with negative control 404; key modulus matched leaf cert modulus.
  Findings 82/84 are real but still need fresh traffic binding (ev=0). Findings
  71 (JSON content type, not executable), 78 (user enumeration excluded) and the
  Google-Maps-key sub-claim are reject/NA-leaning; 86 needs full OAuth
  code-to-redirect proof; duplicates should be merged into root-cause clusters.
- Top next-session hypotheses: QZ key/cert on `*-phoenix-retail.grofers.com`
  (verified), same WMS routes on Tier-1 Blinkit domains (`*.grofer.io`), unauth
  PII endpoints from leaked Hyperpure `APIendpoints.js` (`*.hyperpure.com`),
  full OAuth code flow on `mcp-server.zomato.com`, leaked `x-zomato-api-key`
  against more v2.1 endpoints, `*.zomans.com` auth bypass, other secrets in
  leaked `sourcesContent`, unauth WMS writes, verifyUser→OTP ATO chain, and
  `/register` DCR abuse.
- H1 credential ambiguity: an earlier in-container agent reported `/v1/me` → 401
  ("not a Customer API token") and concluded program-side token; note `/v1/me`
  is the Customer API endpoint, so a Hacker API token would produce exactly that
  response. Added `h1 action diagnose` (tests `/v1/hackers/me`, hacker programs/
  scopes, `/v1/me`, customer programs/scopes) — run it at next session start to
  determine the token type before relying on `me/my_reports/submit`.
- Environment blockers from the audit: DNSLog disabled/no token, proxy pool
  empty, notification channels empty, toolchain missing some scanners until
  bootstrap finishes; LLM pool configured and working (Numes DeepSeek v4.1 Flash
  profile 6). The 3 H1 skills were missing in that session only because it ran
  the pre-Phase-1 checkout; next session's power-up installs them.


## Auto-agent autonomy wiring
- Power-up now binds ALL custom tools (including `h1`, `access_matrix`, `jwt_lab`, etc.) to the `auto` agent, not only worker/planner/pentest/reporter/retester.
- Power-up binds all desired skills (including `h1-program-rubric`, `h1-duplicate-hunter`, `h1-report-quality`, `triage-rubric`, `verification-retest`, `hackerone-submission-pack`) to `auto`.
- Power-up also ensures `auto` has the system report/evidence tools: `report_finding`, `update_finding_report`, `get_finding_traffic`, `bind_finding_traffic`, task/finding query tools and traffic tools.
- Result: a conversation in the ARTEX `auto` agent can run the complete HackerOne loop itself: diagnose auth, list programs/scopes/policy, check scope, diff scopes, search hacktivity/my reports, verify/triage, generate/validate report, queue and submit (direct mdry-run or guarded auto_submit), and sync outcomes. The complete loop runs inside ARTEX itself; Arena directs/verifies it through the Drive Arena Ops Bridge.
