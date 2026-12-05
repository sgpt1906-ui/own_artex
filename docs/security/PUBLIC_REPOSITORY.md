# Public repository security status

## Baseline hardening

- CI uses a read-only default token; checkout does not persist credentials.
- Live session, stop and manual image builds require the repository owner and main ref.
- Public issue/comment authors cannot trigger the secret-bearing LLM bot.
- UI exposure defaults to private Tailscale Serve. Funnel is still an explicit opt-in.
- Image tags are validated and passed through environment variables, not injected into shell source.
- Private sample/evidence paths are excluded from Git and container build contexts.
- CODEOWNERS requests owner review for deployment-sensitive paths; a ruleset is required to enforce review.

These changes do not revoke credentials, erase public history/logs, or prove samples safe.
Existing runs are unaffected. Future analysis-app authorization must be added explicitly;
current owner-only guards intentionally do not authorize a new GitHub App automatically.

## Settings requiring owner attention

The current integration returns HTTP 403 for Actions permission settings and enabling
vulnerability alerts. In GitHub Settings, configure:

1. Actions: read-only default workflow permissions; disallow Actions creating/approving PRs.
2. Require approval for all outside-contributor workflow runs where available.
3. Enable secret scanning, push protection, dependency alerts and security updates where supported.
4. Protect main and release tags with rulesets, review requirements, and restricted bypass.
5. Review historical public logs/artifacts and published container layers; delete sensitive
   outputs and rotate any exposed credentials. Deletion cannot recall copies already downloaded.
6. Use a protected deployment environment before introducing automated workflow dispatch.

## Proposed cross-runner boundary (not deployed)

Use short-lived GitHub App installation tokens in a controller broker with an allowlist
of workflows, fixed refs, bounded inputs and per-task quotas. No code/workflow editing permission.
GitHub Actions write scope is broader than dispatch alone; enforce narrower policy in the broker.

A separate runner is a separate machine. Docker service names/localhost do not span jobs.
Prefer asynchronous encrypted sample/result transfer. If live communication is needed,
connect only trusted runner-side brokers over an ACL-restricted ephemeral Tailscale network,
with application authentication. Sample execution guests never join the control tailnet,
receive tailnet keys, or obtain routes to ARTEX, PostgreSQL, or private tailnet devices.

## Initial validation

- Four workflow regression tests pass; existing Numes configuration test passes.
- 1,570 locally reachable historical Git blobs screened for selected private-key,
  GitHub-token, AWS-access-key and age-identity patterns. Only candidate path was
  `chatbridge/outbound_test.go`, containing intentional redaction test fixtures.
- This limited pattern screen is not a comprehensive secret audit and does not
  inspect past Actions artifacts/log archives, external forks, or published image layers.
