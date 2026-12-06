# Performance-first disposable-host build — 7 December 2026 IST

New owner direction: malware isolation is not an acceptance criterion. Prioritize
working efficient free hosted runners; tighten boundaries later. New deadline:
03:00 IST / 21:30 UTC. This is a new source-build phase; no tests/workflows/pushes
are run until its explicit end.

## Source changes

- Explicit `performance_host_mode` in the live session workflow. Default strict
  behavior is retained; owner-selected performance mode does not require new
  repository secret/variable administration or independent worker ACL tags.
- Derive parent-run/source/profile-specific masters from existing trusted
  enrollment bootstrap; derive session tokens separately. Bootstrap, PAT, Drive
  and provider credentials do not reach payload processes. Shared tag is an
  explicitly accepted operational policy, not falsely attested isolation.
- Exact-source automatic Actions dispatch and run correlation use a dedicated
  performance worker workflow; existing strict worker workflows remain strict.
- `android-network` is distinct from `android-offline`. It shares host networking
  and DNS with an otherwise minimal engine filesystem; the offline profile keeps
  its loopback-only check. GitHub/provider network limits still apply.
- Network profile is carried through controller, plans, storage/restore, MCP,
  UI reservation/recovery/recipes, argument validation and reports.
- Private HTTP over Tailscale is the selected operational alternative to the
  repeatedly failed certificate service. No TLS verification bypass or public
  URL is introduced. Current-source application is built for performance sessions.
- GitHub Models is an explicit session-lived provider alternative using only
  `models:read` inference permission; existing configured provider pool remains.
  Free quotas and token expiry still apply. Deterministic evidence-linked plans
  remain available without a model and are not called LLM reasoning.
- Real scheduler/gateway/remote Runtime proof harness compiles only repository
  owned EXE and network APK, requests both profiles, checks actual operations,
  source-bound evidence, report, file export and fixed unauthenticated APK HTTPS
  observation. No production/Drive state is touched by this proof.

## Verification

Pending explicit end of source-build phase. No prior result verifies these edits.

### Explicit source-build phase end and first verification

Source-build phase explicitly ended before compilation/test/workflow execution.
First local verification: **296 lab tests PASS, 13 workflow-security checks PASS,
277 frontend tests PASS**, TypeScript PASS, Python compilation and shell syntax
PASS. Biome formatted the added frontend profile option; existing non-failing
warnings remain. No hosted/remote execution is claimed by these local passes.
A dedicated performance analysis agent avoids overwriting the owner's existing
agent prompt; the UI obtains its fixed allowlisted identity from capabilities.
