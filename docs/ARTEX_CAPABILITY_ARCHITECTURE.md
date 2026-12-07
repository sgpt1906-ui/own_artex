# Better ARTEX: capability-first architecture

## Product objective

An agentic cybersecurity assistant for authorized red-team work: understand a
scope, plan, discover capabilities, acquire missing tools where permitted,
delegate execution, interpret evidence, and report reproducible findings. The
binary/mobile lab is one execution backend, not the product's defining workflow.
No finite image can contain every tool or guarantee expert-level autonomy.

## Execution path

User scope/objective → ARTEX orchestration/planner → shell-capable worker →
built-in tools / deferred MCP / task-local acquired tools / remote lab workers →
evidence and findings → report and resumable state.

- Existing agent sessions govern shell/tool permissions; orchestration does not
  gain unrestricted shell execution by loading a skill.
- Existing SearchExtraTools/ExecuteExtraTool provides deferred MCP discovery.
- `skills/tool-acquisition/SKILL.md` supplies the missing-tool decision path.
  Existing bootstrap binds self-contained skills to pentest/planner/worker when
  owner-requested Numes configuration is applied. It does not silently replace
  owner prompts or enable every external MCP server.
- Tool packages belong in task workspaces. Privileged or unsupported tools need
  a provisioned execution backend; installation is not magically guaranteed.
- The control plane retains provider/storage/repository/network authority.
  Payloads and downloaded tool processes must not receive those credentials.
- Task scope, budgets, evidence provenance and stable action IDs remain required.

## Four Numes keys

Configure GitHub Actions secrets `NUMES_API_KEY_1` through `NUMES_API_KEY_4`.
Do not put keys in chat, source, workflow inputs or examples. Legacy
`NUMES_API_KEY` remains a slot-1 fallback. Re-run bootstrap with owner-requested
Numes configuration application when ready; it upserts stable profile names.
Keys are bootstrap-only, not passed to payload workers. Duplicate slot keys are
rejected rather than presented as independent capacity. Missing slots are skipped.

The first configured slot becomes active; other profiles use the existing LLM
pool's pre-output failover/cooldown behavior. Four keys do not imply four times
the rate limit: provider/account-wide limits still apply, and the active profile
normally heads the chain. Four worker slots are configured separately from key
selection. No mid-stream or uncertain tool-action replay is introduced.

The existing template uses `deepseek/deepseek-v4.1-flash:free` at
`https://api.numes.ai/api/v1`. This identifier, context size and rate limits have
not been newly validated against the provider. Confirm them before live use.
Profiles/keys already stored but omitted from later bootstrap are not deleted
automatically; disable obsolete profiles explicitly in LLM settings.

## Current status and validation freeze

This structure reuses ARTEX's agent, pool, shell, skills, MCP and evidence layers.
New multi-key bootstrap and acquisition guidance are implemented source, not a
claim of a verified autonomous cybersecurity expert. Actual runtime install
capability, broad tool coverage, and full autonomous investigations remain
unverified. Per owner instruction, do not run tests or start deployments until
explicitly authorized. Reading existing process/workflow status is permitted.

Original upstream is `BaaRai/ARTEX` (the Go module path is historical). Review
upstream changes before integrating; no automatic upstream merge is performed.
