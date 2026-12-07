# Upstream integration — 7 December 2026

Source: https://github.com/BaaRai/ARTEX, branch main.
Imported baseline: `490b4e68` (recorded in this fork's README).
Upstream snapshot: `4dc6f33f` (full identity available in merge parent
`5fa0dbe0^2`), including the task-proxy nmap updates after `3f5597f9`.
Re-fetched directly from BaaRai/ARTEX at 13:52 UTC; no newer unintegrated
commits were present. Earlier notes naming only `3f5597f9` understated the actual
integration target; the merge parent and imported nmap source establish it.

The fork was originally imported as a source snapshot, not as a descendant of
upstream history. The complete baseline-to-upstream patch was therefore applied
with Git's three-way content merge, using upstream baseline blobs. No upstream
code area was deliberately excluded. The upstream parent is subsequently joined
into this branch's ancestry so future integrations have a normal merge base.

The patch changes 330 paths (132 additions, five deletions, 193 modifications).
It includes agent/provider/LLM policy, intercept and egress controls, database
migrations, evidence export verification, deployment/Helm, wordlists, skills,
frontend updates and upstream test sources. Importing test files does not execute
them.

## Conflict resolutions

- `.dockerignore`: union of upstream wordlist exclusions and custom credential,
  sample, evidence and runtime exclusions.
- `.env.example`: complete upstream options plus custom deployment paths and
  Tailscale examples. Numes credential slots are documented, never populated.
- CI/release: upstream action revisions and coverage changes; preserve custom
  checkout credential isolation, owner/release gates, lab/source checks and
  diagnostic Go-output wrapper. These definitions are not executed in this phase.
- Web manifest/lock: upstream versions (including xyflow13), retain the custom
  @noble/hashes dependency needed by analysis evidence and custom npm scripts.
- Dockerfile, server routes, LLM UI and navigation merged automatically with
  custom analysis routes, reasoning fixes and evidence controls retained.

## Explicit validation boundary

Only the **pre-integration** access revision was started/checked: controller
`47828122064`, independent authenticated Chromium peer `47828221047` SUCCESS.
The live session is immutable at that revision and is not this merged source.

At owner direction: no build, lint, syntax check, unit test, integration test,
scanner, payload or deployment of the integrated application or new capability
features has been run. Subsequent session-only storage diagnostics and synthetic
persistence tests use the owner's explicit first-phase exception, not general
permission to test the import; see `OWN_ARTEX_SETUP.md`. Integration
commits carry `[skip ci]` to suppress push/PR CI. A conflict-free merge is not
proof of runtime compatibility. The upstream snapshot is a point-in-time target,
not a claim to include future upstream commits.
