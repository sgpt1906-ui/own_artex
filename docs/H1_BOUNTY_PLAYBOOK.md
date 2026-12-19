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
- Numes/LLM provider configuration in container Hermes.
- DNSLog/interactsh server+token for blind OOB proofs.
- Rotating egress proxy pool.
- Notification webhook/Telegram for findings, submissions, triager replies.
