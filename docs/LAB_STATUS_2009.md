# Completion plan and evidence — 6 December 2026, 20:09 IST window

This is a status report, not a claim that every submitted-EXE/APK capability is finished. The owner now accepts private Tailscale Serve and prefers disposable GitHub Windows runners. Public Funnel is optional. Nothing here grants unlimited provider capacity or guarantees that an abrupt termination saves the latest unsynced bytes.

## Work completed in this window

- Fixed the preceding revision's frontend CI format/import/effect-reset failures. A later npm install rewrote package formatting; that was separately corrected before the final local checks.
- Updated dependencies: `npm audit` reports **zero vulnerabilities**, down from 20 at the start of this window. This is an advisory result, not proof of absence of defects.
- Four-hour normal-session default; ten-minute encrypted checkpoints retained. No automatic fresh database after a failed restore.
- Private Serve is the script default. Reused public forwarding is explicitly cleared before private setup, and the exact listener/proxy configuration is checked. Extra public forwarding, hosts, handlers and listeners are rejected.
- Added **explicit** `serve-http` for certificate-service independence. This is private HTTP over Tailscale's encrypted overlay, **not HTTPS**. It is never selected automatically and must never be forwarded onto the public internet. A separate `-http` node name avoids downgrading a previously HSTS-protected HTTPS origin. Password authentication and restrictive tailnet ACLs remain necessary.
- Analysis UUIDs retain cryptographic randomness where browsers withhold `randomUUID` on HTTP. Final SHA-256 checks remain mandatory, using WebCrypto where available and a pinned SHA-256 implementation otherwise. No Math.random substitution, skipped hashes, TLS bypass or insecure-certificate flag.
- Retry-stable reservations now serialize across independent SQLite connections, with rollback tests covering request/session/event atomicity.
- Browser tests cover reloads, conflicting reservation reuse, malformed local records, blocked storage, account namespaces and non-idempotent model-turn phases.
- Added real age single-session export/decrypt/wrong-key rejection to the hosted encryption suite. Recipient admission is bounded, private-owned and rejects symlinks/hard links and oversized configuration.
- Added a fixed repository-owned Windows GUI EXE test: direct hosted-runner execution, ordered logs, two desktop captures, hash checks and local cleanup. No uploaded EXE, external control or public evidence artifact.
- Added owner-opted real-model generated-evidence integration: separate disposable app/database, one conversation/turn, private MCP, requested immutable finding/report IDs and persisted-result verification. Provider credentials are not passed into the analysis controller. No user evidence, Drive, PAT or production state is used.

## Measured results so far

- Local Python boundary suite: **242 passed** after recipient, read-rejection and configured-pool boundary additions.
- Serve admission suite: **8 passed**; workflow security suite: **7 passed**.
- Local full frontend suite after certificate-independent support: **272 tests passed**, production static build passed (34 pages), TypeScript and Biome CI passed. Existing non-fatal lint warnings remain.
- Hosted Windows owned-EXE desktop fixture: passed in expanded run **47658280656**, revision **9636be4**. The same job also passed real single-session age export verification.
- Hosted explicit private-HTTP Serve fixture: passed in run **47658970478**, revision **5e6132c**. Private-address routing and a harmless protected path were observed; this is not an independent peer ACL or production application deployment audit.
- Private HTTPS failure run **47658426779**: configuration admitted, TLS internal alert / curl exit 35; explicit certificate request reported a certificate-service error. No rate-limit, permission-denial or HTTPS-disabled category was detected. This narrows the observed fault, not the provider's internal root cause.
- Android first namespace proof failed at launcher permission. A narrowly scoped AppArmor launcher allowance then passed the namespace smoke check without globally disabling the host restriction. The next proof exposed an ADB local/remote-server startup problem and a client that closed its pipe after a valid correlated read rejection. Both were corrected: default ADB is namespace-local; transient observations may be retried, while side-effect errors remain ambiguous and close the client. **47660729809 passed on ab0fe8c**, observing the owned APK UI and hash-bound screenshot/log evidence through offline pipes, with stop and cleanup. This is not independent submitted-APK containment approval.
- The first real-model fixture **47659238785** failed. Follow-up **47659598957** reached turn completion but recorded a provider rate-limit category and no requested finding. There were no observed finding/report tool calls. A final test using the existing configured failover pool (**47660822252**) also failed to persist the required finding and still recorded a rate-limit category. Keyword mentions are not proof of successful tool calls. The real-model proof remains failed; do not equate chat acceptance with a completed investigation.

## Remaining project tasks — do not hide these behind passing unit tests

| Task | Current boundary | What establishes completion |
|---|---|---|
| Private normal ARTEX use | New access source is on PR33; not automatically deployed by editing this branch | Green required CI, reviewed integration, available image, normal main session restore/login/checkpoint/stop observations |
| Submitted Windows EXEs | Only the fixed owned runner fixture is exercised; no general remote execution worker registered | Explicit risk-accepted host-worker design, ordinary-user policy, restricted session control/evidence authority, ingress, screenshots/logs, interruption handling and real cleanup observations; no claim that disposable means credential-free or tamper-proof |
| Submitted Android APKs | Dormant namespace runtime, not a registered execution profile | Actual emulator/owned-APK proof followed by independent boundary review and reviewed controller/worker integration |
| Autonomous investigation | Tool/agent registration and deterministic pipelines tested; real-model proof separate | Observe actual model tool calls and evidence-linked immutable findings/reports, then separately prove real worker allocation rather than infer it from a reservation |
| Worker credential/network separation | Default-off exact-SHA and independent-secret/ACL gates retained | Review actual tailnet grants, independent worker identities and narrowly reachable ingress; configuration booleans are not policy audits |
| Recovery across four-hour sessions | Periodic encrypted persistence, recovery references and restore tests exist | Exercise the deployed revision through interruption, restore and exact operation reconciliation; final teardown alone cannot protect the most recent checkpoint interval |
| Public HTTPS | Optional, no longer a completion requirement | Provider certificate service recovery plus independent TLS/authentication observations, if public access is desired later |

## Normal-session instructions once integrated

Use the normal main-branch `run-artex.yml`, 240 minutes, ten-minute checkpoints, and leave first-install confirmation off when restoring existing state. Use `serve` for private HTTPS if certificates work; deliberately select `serve-http` only if you accept the clearly labelled private non-TLS transport. Connect your browser device to the authorized tailnet. Keep experimental analysis and worker allocation off until their independent gates are satisfied. Read the session URL from private storage; do not publish it accidentally in Actions summaries.

All credential-bearing state remains private. No secrets need to be pasted into chat. This work does not change repository visibility or activate unknown-file execution.

## Final verification/update boundary

- Full general CI **47659606847** passed on **3728664**, including pinned Go, stable Go, race tests, frontend, Python, shell and vulnerability checks.
- The later code revision **8e94cf8** passed expanded hosted checks **47660822985**. Its general CI **47660827359** had passed frontend/Python/shell/vulnerability jobs and was still running Go jobs at the final recorded read. Do not call that whole run green until it finishes.
- The new private-HTTP mode and UI updates remain on PR **33** until integration; no normal ARTEX session was launched, no production activation variables were changed, and no submitted payload was executed in this window. A successful fixture is not a deployed main-branch feature.
- The older failed public/private TLS tests remain failed. Certificate-independent access is a distinct explicitly chosen private mode, not a TLS repair claim.
- Obsolete duplicate CI runs from this work window were cancelled to release hosted capacity; they are not passes. Current-source checks and owned-fixture runs remain separately identified.
