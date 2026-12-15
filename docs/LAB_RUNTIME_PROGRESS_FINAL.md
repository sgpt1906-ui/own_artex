# Final runtime-window results — 6 December 2026

Read together with LAB_RUNTIME_PROGRESS.md and the archived [ARTEX lab plan](history/ARTEX_LAB_PLAN_2026-12-14.md). The active [`ARTEX_LAB_PLAN.md`](ARTEX_LAB_PLAN.md) path is a pointer/supersession notice, not the former plan. This is dated evidence for the sample-analysis lab only; it does not establish Hermes integration readiness or declare autonomous sample analysis complete.

## Proven

1. Real ARTEX runtime test 47592955727 succeeded, including actual app authentication,
   executor-UID MCP discovery, exact approved tool set, additive/idempotent agent
   registration, and executor-side real Android/Windows preflight dispatch/status.
   This was not an LLM-driven task.
2. Main-session runs 47593200348, 47593783468 and 47594358777 each restored real
   encrypted Drive state, configured the broker and completed ARTEX/MCP bootstrap.
   Each guarded final encrypted save and teardown succeeded. Repeated real restores
   exercised the newly persisted broker ledger and registration, not only a mock.
3. Main integration remains default OFF. The test sessions explicitly enabled it;
   no guest, arbitrary-execution tool or sample endpoint was enabled.
4. SQLite WAL checkpoint stress completed: 300.07 seconds, 2,376 concurrent online
   checkpoints, 3,947 recovered sessions, 1,571 ambiguous sessions preserved, zero
   restored redispatches and zero real GitHub calls. Report:
   `.lab-state/ledger-session-window.json` (ignored, non-secret metrics).
5. Final local checks: 93 lab tests, 7 workflow security checks, expanded snapshot
   restore/retention/corruption/stop/optional-private-ledger integration all passed.
6. Hosted Compose fixture at 47593623248 passed the actual profile-retention and
   second-pass dummy Tailscale-key resolution checks, together with Docker RPC/
   isolation/restart, Android and Windows fixture jobs.
7. Full source CI 47592946693 passed. Later UI/configuration revisions have their
   own CI conclusions; do not substitute an older pass for an unchecked latest run.

## Actual faults found and corrected

- Disposable internal-only application network did not provide the expected Docker
  host-loopback mapping. Added a trusted frontend bridge and strict loopback-only
  port validation; the real runtime test subsequently passed.
- Rendered Compose needed optional profiles retained and late-bound TS_AUTHKEY
  interpolation for a key minted in a later step. Actual two-pass Compose testing
  now verifies both. The corrected main session reached Tailscale/Funnel setup.
- Removed raw sidecar logs, Funnel status and private URL from public failure
  annotations; only allowlisted HTTP/curl status categories are emitted.

## Still failing: public Funnel readiness

- 47593200348: UI sidecar failed to start; final save succeeded.
- 47593783468: sidecar reached Running, internal ARTEX readiness and Funnel command
  succeeded, but external readiness failed; final save succeeded.
- 47594358777: reproduced external failure with **HTTP=000, curl_exit=28** (timeout),
  with the private URL withheld. Final save and teardown succeeded.

No successful public session/watch-loop completion is claimed. No active session
or new working UI URL is being handed over by these tests. The authenticated
Funnel requirement has not been weakened to private-only Serve, nor has the
readiness gate been bypassed. The reason for the external timeout is NOT proven;
next diagnose DNS/address family, connectivity, Funnel status/ACL/certificate and
relay propagation using private/coarse diagnostics, before further promotion.

## Merged changes and scope

PRs #19–#24 implement registration, session wiring, ledger persistence, test-network
fixes, generated-config correction and safe diagnostics. Some narrow/test-only
fixes were merged while broader checks were pending; relevant unit/fixture checks
and successful final conclusions must be reported separately. Superseded redundant
CI runs were cancelled, not counted as successes.

Other unresolved plan gates remain: private cross-runner broker identities/ACLs
and live evidence transport; complete harmless Android E2E through ARTEX and Drive;
quarantine/static parsers; contained licensed Windows guest; autonomous analysis
agent and user live controls; real revocation/quota/loss tests; self-extension and
compatibility expansion; full publication/history/dependency/security review.

No PAT value was retrieved, copied into chat, mounted in ARTEX, embedded in MCP
configuration, exported as an artifact or written into a snapshot. The trusted
host/broker still holds authority by design; no protection against host compromise
or VM escape is promised.

## End-of-window validation

- Full corrected UI/config source CI **47593626711 SUCCESS** (checked 07:19 IST).
- Broker durability **2640.43 seconds**, **5,236 unique fake dispatches**,
  **36,652 duplicates suppressed**, zero real GitHub requests.
- Another **24 complete local suite runs**, **2,232 test executions**, zero
  failures, 142.51 seconds. No claim of production/sample readiness follows from
  these offline endurance checks.
