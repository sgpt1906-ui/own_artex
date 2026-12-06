# Analysis expansion: test/build/test verification

Final test window: observed clock 2026-12-06 09:30 UTC / 15:00 IST reached. The repeated suite/build loop completed rather than stopping early. A latest-CI rerun status is recorded below separately.

## What is now demonstrated

Source revision `c0e9f6809756d539a46c666a27b998d38ce2f2dd`, on the existing `arena/e83b5908-own-artex` branch / PR 33:

| Check | Actual result / evidence |
| --- | --- |
| Full repository CI | PASS: https://github.com/sgpt1906-ui/own_artex/actions/runs/47629129211 |
| Expanded boundary/container/persistence checks | PASS: https://github.com/sgpt1906-ui/own_artex/actions/runs/47629124725 |
| Existing integrated private pipeline and actual ARTEX fixture | PASS: https://github.com/sgpt1906-ui/own_artex/actions/runs/47629124698 |
| Foundation checks | PASS: https://github.com/sgpt1906-ui/own_artex/actions/runs/47629124726 |
| Local production frontend build | PASS, repeated during the soak; hosted CI also passes static export |
| Browser screenshot preview | Three dedicated tests pass: signature/IHDR, axis and pixel budgets, truncation/format mismatch |
| Ordinary host daemon lifecycle | Actual UID 10002 launch, clean environment, empty supplementary groups, private umask, duplicate/stale start rejection, pidfd-scoped graceful stop, using an inert fixture daemon |
| Windows source and journal primitives | Actual hosted Windows parsing and 100 create/replace/read/cleanup cycles of the three selected journal/validation functions; no guest agent or submitted sample started |

The expanded hosted job really builds and executes the four optional **static parser containers** (pefile, LIEF, YARA and disassembly). It uses generated inert PE bytes, an uncredentialed fake dispatcher, and a real loopback controller HTTP exchange. The worker applies its actual resource preflight and Docker restrictions. The test checks scoped ingress, heartbeat/completion, image-ID provenance, hash-bound private report acceptance, payload cleanup and immutable aggregate report creation. Loopback/tag exceptions are mocks confined to that test process; production private-origin and immutable-image checks are not relaxed.

The same job uses real `age` and `rclone` against a disposable **local remote**, proving full and incremental save/restore, verified object reuse, recipient-specific cache namespaces, recipient rotation and old-key rejection. This is **not a new Google Drive or main-workflow deployment proof**. Prior Drive results are separate historical evidence.

## Bugs found and fixed by these cycles

- Restore used `rclone copyto --max-size` for single-file sources; the hosted distro rejects that combination. Restore now streams `rclone cat` into an exclusive private file with byte and time limits, process-group cleanup and partial-file removal. Tests cover oversized output, tool failure, timeout, existing-file preservation and symlinks.
- SQLite page integrity alone accepted some mutated journal text. Restore now validates core identities, state/counter types, references and JSON before installation, and rejects triggers/views. It still does not authenticate a writer or prevent rollback.
- Python 3.11 and 3.12 accepted different native JSON nesting depths. Guest-frame decoding now explicitly rejects depth over 64 before constructing the object graph, as well as duplicate keys and nonfinite numbers.
- PowerShell bound the plain `$null` backup-name argument to `File.Replace` as an empty string. `[NullString]::Value` fixes replacement; the hosted Windows primitive test now passes.
- Isolated Android unbuffered command writes could be partial or stall indefinitely. A nonblocking deadline-bound write loop is now covered with real pipes. No emulator/APK execution is implied.
- The certificate-prewarm fixture had a Python local-import scoping error; mocked success/timeout control-flow tests now cover it.
- The periodic checkpoint service and the publisher no longer contend on the same nested lock filename.
- Frontend format/type issues were corrected, tab changes are disabled while workbench requests are busy, and screenshot preview limits are shared by both preview paths.

The final Python fixture suite has 223 tests; workflow-security checks and frontend tests are additional. A running in-development soak captured one temporary failing cycle while restore validation was being tightened; the inventory sentinel was then correctly accounted for. This is recorded rather than presenting the entire development interval as failure-free.

## Long-running generated-fixture testing

These are deterministic mutation/soak exercises, **not coverage-guided fuzzing, a security audit or a containment proof**. Many mutations hit invalid structures or unused archive padding.

- Parser pass 1: 1,156,107 cases over 1,700 seconds; no assertion failures; maximum observed case 0.0199 seconds; peak RSS 42,632 KiB.
- Parser pass 2, seed 1906: 1,078,850 cases over 1,600 seconds; no assertion failures; maximum observed case 0.0258 seconds; peak RSS 31,944 KiB.
- Restore pass 1 after the semantic-validation fix: 177,392 cases over 1,600 seconds; 75,904 rejected without installing a destination; 101,488 accepted and queried after integrity validation.
- Restore pass 2, seed 1906: 178,077 cases over 1,600 seconds; 76,060 rejected without installing a destination; 102,017 accepted and queried after integrity validation.
- Whole-suite regression and production-build loop continues to the deadline. Final totals: 572 completed suite cycles, 571 passed, one recorded development-time failure at cycle 155; all 417 subsequent cycles passed. All nine periodic production builds passed. The soak process exits nonzero because it preserves the historical development failure instead of erasing it.

Reproduce bounded mutation exercises with:

```sh
python3 scripts/lab/parser_mutation_test.py --seconds 30 --seed 1906
python3 scripts/lab/restore_mutation_test.py --seconds 30 --seed 1906
python3 scripts/lab/run_boundary_tests.py
```

Generated fixtures, private temporary keys, raw runtime state and local caches are not committed or published as artifacts.

## Funnel is still blocked, not silently downgraded

The real opt-in certificate-prewarm attempt https://github.com/sgpt1906-ui/own_artex/actions/runs/47626361417 failed. Its bounded public annotation reports a certificate service error, no issuance-rate-limit indication, and subsequent public TLS internal alert / HTTP `000`. The node was online and advertised a Funnel capability; those observations do not establish valid HTTPS configuration or successful exposure.

No application/user data was served: the fixture exposes only readiness and rejects its root. No switch to private Serve, insecure TLS bypass, account/ACL change, hostname/key disclosure or readiness claim was made. Further progress needs the tailnet/certificate-service issue resolved; repeated source changes cannot manufacture a valid public certificate.

## What is not complete or production-ready

- No submitted EXE/APK dynamic execution was enabled or verified in this window.
- No licensed isolated Windows guest with demonstrated ordinary-user desktop automation, sample containment and live evidence has been proven. Windows journal primitives and a fake UNIX-to-COM protocol are not that proof. The sample/agent same-user tampering boundary is unresolved.
- The dormant isolated Android submitted-APK runtime still lacks a real hosted emulator/namespace execution proof; pipe tests are not such a proof.
- No real automatic remote allocation using the new gateway/ACL identities, no independently reviewed narrow tailnet policy and no main-session allocator lifecycle proof.
- No autonomous LLM end-to-end submitted-file investigation or unrestricted self-extension. Recipes compose fixed reviewed actions; skills are untrusted text, not host-shell plugins.
- No approved published toolbox digest, dependency/license promotion review or activation of its production policy.
- The incremental persistence path is separate and opt-in; writer authenticity, antirollback, orphan retention and deletion/retention policy remain unresolved.

All unproven activation gates remain default-off. The selected-repository PAT was not read back or printed; no secret or production activation variable was changed. This is substantially tested groundwork, not completion of the full autonomous malware-analysis goal.

## Deadline-close verification

- Soak finished at `2026-12-06T09:30:00.000167+00:00`, after the final suite cycle passed at 09:29:59.449 UTC. No work was represented as completed before it ran.
- Fresh post-deadline source compilation and **223 Python tests passed in 12.187 seconds**. Seven workflow-security tests and three dedicated PNG tests also passed separately; final local static frontend export passed.
- Parser pass 3, seed 42033: **609,639** further generated cases over 900 seconds, maximum case 0.018 seconds, peak RSS 31,520 KiB; PASS. Total across the three long passes: **2,844,596 cases**.
- Total across both long restore passes: **355,469 cases**, including **151,964 atomic rejections** and 203,505 accepted/query-checked states.
- Latest test-only source revision `d3c5cd64d3afd1ed22eedf60be38e9ecbeaa36e7`: expanded verification PASS https://github.com/sgpt1906-ui/own_artex/actions/runs/47631575769 ; integrated private pipeline PASS https://github.com/sgpt1906-ui/own_artex/actions/runs/47631575992 ; foundation PASS https://github.com/sgpt1906-ui/own_artex/actions/runs/47631575783 .
- The latest full CI https://github.com/sgpt1906-ui/own_artex/actions/runs/47631580727 initially failed at `go test -race`. A failed-job rerun was requested once and remains in progress at this documentation snapshot. The raw log-download host is inaccessible from this workspace, and the available annotation gives no failing test identity; **the failure has not been classified as a flake or fixed**. The last fully green full CI for the same implementation, before the four new static-budget tests, is the `c0e9f68` run listed above. Do not treat that earlier green result as a pass of this latest run.

No merge, production activation, toolbox publication, secret read-back or account-policy change was performed. PR 33 remains the review boundary. The remaining blockers above are real; these testing totals do not make the full user-requested dynamic-analysis system complete.
