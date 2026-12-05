# Saved credential dispatch verified

The uploaded Artex-Lab preflight workflow matched the reviewed controller copy byte-for-byte.

PR #16 adds an owner/main-only, manual controller workflow. The saved ARTEX_LAB_PAT is passed only to the trusted Python step, removed from the environment, and never emitted as output, file or artifact. The script dispatches exactly the Android and Windows harmless profiles, correlating UUID run title, workflow path, main branch, commit SHA, event and actor. Ambiguous requests are not automatically retried.

## Observed results

- Controller check: https://github.com/sgpt1906-ui/own_artex/actions/runs/47559761070 — SUCCESS (46-second job).
- Android (first dispatched): https://github.com/sgpt1906-ui/Artex-Lab/actions/runs/47559785067 — SUCCESS.
- Windows (second dispatched): https://github.com/sgpt1906-ui/Artex-Lab/actions/runs/47559787411 — SUCCESS.
- Local lab suite: 68 tests passed.

This verifies actual saved-credential cross-repository dispatch and correlated successful completion, not merely read access. Full run-log download from this workspace failed at the GitHub log-storage host; conclusions were independently read using the GitHub run API. The successful controller job also requires both correlated runs to succeed.

## Not yet enabled

This is not a deployed persistent broker, ARTEX runtime registration, private live transport, Drive evidence wiring, Windows guest containment or submitted-file analysis. These preflights execute no samples. The existing ARTEX deployment, Drive archive and Funnel were not changed. Actual future sample jobs must check requirements before ingress and must not fall back to native unknown-file execution.
