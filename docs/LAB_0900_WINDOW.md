# ARTEX lab continuation — 6 December 2026, 07:55–09:00 IST

## Delivered and experimentally verified

PRs #25–#31 added failure-only privacy-preserving Funnel diagnostics, private
atomic workspace-file ingress and bounded static triage validation. Static triage
is a trusted-host primitive, NOT registered with ARTEX or enabled in production.

- Private ingress uses explicit workspace-relative selection, no-follow directory
  traversal, regular/non-hardlinked files, UUID identities, streaming SHA-256,
  source-change checks, atomic publication and private filesystem modes.
- Capacity controls include payloads, metadata, reports and crashed staging
  objects. Concurrent import and storage-pressure tests preserve existing data.
- Static worker performs bounded strings/header/inventory inspection only:
  PE architecture/CLR-directory declaration and APK-shaped ZIP directory traits.
  It does not execute files, extract archives, decode Android permissions,
  verify signatures, decompile code, issue a malware verdict or finish analysis.
- Docker adapter uses the inspected immutable image ID, non-root UID, read-only
  root and payload, no network, dropped capabilities, no-new-privileges,
  CPU/memory/PID/file-descriptor/time/output bounds, no host Docker socket or
  broker/Drive credentials. Output remains private, untrusted evidence.
- Hosted harmless-fixture runs **47599281226**, **47599355308** and
  **47601877385** all succeeded. The last includes the crash/quota hardening.
  Actual container checks verified non-root execution, failed writes, external
  network denial, no host socket/credential mount and hash-matched private reports.
- Current local suite: **113 tests passed**. Public-workflow security checks:
  **7 passed**. Snapshot restore/corruption/fresh-guard/retention/stop-signal/private
  broker-ledger checks passed. Funnel diagnostic tests: **6 passed**.
- Endurance regression: **276 × 110 = 30,360** test executions in **1704.50s**,
  then **146 × 113 = 16,498** executions in **903.39s**, **zero failures**.
- Deterministic synthetic malformed-header probe: **2400.00s**, **7,642,736 cases**,
  **zero failures**, maximum observed case **0.017s**. Generated harmless bytes
  only; not a coverage-guided fuzzer or proof that parsers cannot be exploited.
- Ledger/WAL checkpoint-and-restore soak: **3600.05s**, **28,325 concurrent
  checkpoints**, **62,698 recovered sessions**, **34,352 ambiguous sessions
  preserved**, **zero restored redispatches**, **zero real GitHub requests**.
  These are offline synthetic recovery checks, not cross-runner traffic.
- Source CI **47601871382**, **47601866635**, **47601842856** and foundation
  **47601834318** succeeded. No production capability follows from CI alone.

## Funnel remains unavailable

Latest main session **47601874776 FAILED** at external Funnel readiness.
Encrypted Drive restore, isolated broker setup and quiesced final save/teardown
succeeded. No successful public watch-loop session or working UI URL is handed over.

Coarse diagnostics establish public IPv4/IPv6 DNS, no tailnet/private DNS response,
IPv4 TCP/443 connectivity, no proxy environment, enabled Funnel/Web/TCP config,
IPv4 HTTPS timeout (curl 28 / HTTP 000), TCP connected but TLS handshake not
completed. IPv6 is unreachable. Sidecar netcheck reports IPv4/UDP and relay reachability.

**Correction:** earlier diagnostics matched a normal `derphttp.Client.Connect`
activity prefix as an error. PR #31 corrected this. The last run shows DERP activity
but **no classified DERP error**. No certificate/rate-limit/trust/DNS/reset/timeout
log category fired. Absence of those strings is not proof of absence of a fault.
The root cause remains unknown. Readiness and password protection were not bypassed;
private Serve was not substituted for the required public Funnel.

## Remaining gates

- Resolve Funnel TLS ingress failure with private operational investigation.
- Integrate static ingress/triage with an authenticated controller interface,
  encrypted persistence and lifecycle management only after a scoped review.
  The new private store is NOT yet included in Drive snapshots.
- Private authenticated cross-runner transport, identities/ACLs and live evidence.
- Full harmless Android session through ARTEX, persisted logs/screenshots/files.
- Contained licensed Windows guest, unknown-file dynamic execution and genuine
  autonomous analysis; none is enabled by these static-only changes.
- Guest isolation, revocation, quota/loss, self-extension and full security review.

This is partial implementation, not a claim of completion or perfect containment.
No credentials or submitted-file contents are published by this report.
