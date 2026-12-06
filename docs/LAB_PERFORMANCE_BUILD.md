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

The source-build phase ended explicitly before verification. Results below distinguish local contracts from hosted execution.

### Explicit source-build phase end and first verification

Source-build phase explicitly ended before compilation/test/workflow execution.
First local verification: **296 lab tests PASS, 13 workflow-security checks PASS,
277 frontend tests PASS**, TypeScript PASS, Python compilation and shell syntax
PASS. Biome formatted the added frontend profile option; existing non-failing
warnings remain. No hosted/remote execution is claimed by these local passes.
A dedicated performance analysis agent avoids overwriting the owner's existing
agent prompt; the UI obtains its fixed allowlisted identity from capabilities.


### Hosted repair and verified outcomes (2026-12-06 20:23 UTC)

- **Remote performance E2E PASS:** run `47696747916`, controller job
  `146231422164`, source `1bda3a8`. Real scheduler dispatch with session-lived
  Actions authority, scoped gateway, owned EXE/APK byte transfer, all fixed
  operations, PNG/log/report evidence hashes and Windows file export verified.
  The owned Android APK recorded its fixed HTTPS request with **status 200**.
  Windows child `47696993766` and Android child `47696996306` both succeeded.
- **Configured provider PASS:** run `47696544281`, job `146230710526`, source
  `3073036`. Actual model made one SearchExtraTools and two ExecuteExtraTool
  calls, zero tool errors. The verifier checked the exact immutable finding ID,
  same-session cited blob and report ID/hash/contents in persistent controller
  storage. This is a generated-text exercise, not a claim of arbitrary malware
  analysis or model-driven remote allocation.
- Repaired real protocol defect: EvidenceStore upload acknowledgment omitted
  artifact kind while remote worker required it. Regression test now connects
  the real upload-store acknowledgment to Runtime.publish rather than mocking a
  more generous response. Last full local suite: **299 tests PASS**; subsequent
  overlay/allocator and provider-probe contracts pass focused verification.
- Initial configured PAT dispatch was rejected. Performance mode now uses the
  parent's expiring `actions:write` token, never passed to payload processes.
  Bot dispatch is accepted only after validating the running owner's fixed
  workflow parent, repository and exact source. No repository secrets changed.
- Removed a Tailscale CLI flag conflict; shared-tag workers enrolled on both
  Windows and Linux. Failed proofs cancel their verified child allocations.
- GitHub Models has **not** passed model-tool persistence. Streaming produced
  no useful actions; non-streaming exposed rate-limit failures. A tiny direct
  probe returned HTTP 200 without the expected completion. Additional bounded
  envelope diagnostics distinguish transport success from inference success.
  The configured provider above is the now-proven operational choice.
- GitHub rejected SHA-only workflow dispatch refs (HTTP 422). Repair pins the
  payload-worker checkout to the verified running owner parent SHA instead. The
  trusted bootstrap validates the parent for owner and bot dispatch alike; its
  title carries the expected SHA for durable run-ID reconciliation even after
  the dispatch branch advances. Exact executed-source identity is retained.
  This branch-advance repair is under verification, not yet a hosted pass.
- Production restored-session startup and independent peer/browser access are
  the next checks; the disposable harness is not proof of phone access.

### Branch-advance verification in progress

Run `47697699889` started at source `cf87eb6`. This documentation-only commit
intentionally advances the allocation branch before the child workers start.
The check must still execute the exact parent source, recover both child run IDs,
and finish both profiles; a merely accepted dispatch is not a pass.
