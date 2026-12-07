# ARTEX overhaul — verification ledger

Checkpoint: **6 December 2026, 18:27 UTC / 23:57 IST**. Deadline: 18:30 UTC.
Branch: `arena/e83b5908-own-artex`; PR **33 remains open**, not deployed/merged.
This ledger supersedes older pending/failed descriptions only where an explicit
newer result is recorded. It does not assert general project completion.

## Demonstrated on free GitHub-hosted allocations

| Boundary | Actual result | Scope limitation |
|---|---|---|
| Independent private browser | **47683107338 SUCCESS** on `2fccd19`; host146188457599, peer146188457779 | Two distinct runners, current-source ARTEX UI, private Tailscale **HTTP**, generated evidence. Not phone, HTTPS, production or independent tag/ACL isolation. |
| Live browser evidence | Peer uploaded inert bytes, reserved/reloaded/reselected/cancelled a static session, rendered escaped log and decoded PNG, downloaded actual bytes with SHA-256 verification; zero uncaught errors | Generated same-session evidence, not screenshots/logs/files emitted by a remotely allocated submitted payload. |
| Local current-source Chromium | **47682238811 SUCCESS** on `b6c6a8e`; actual-artex146185730192 | Same upload/recovery/live evidence/download proof in a fresh local fixture. |
| Windows ordinary-user executor | **47678885796 SUCCESS** on `68b3ab3` | Actual medium/non-elevated token, job assignment before resume, real benign EXE through Runtime methods, UI/screen/log/file/stop; local fixture byte transport, not general remote submission or malware isolation. |
| Offline Android executor | **47678921556 SUCCESS** on `1022363` | Actual repository-owned APK through offline namespace Runtime, auto package detection, launch/UI/screen/log/stop; local fixture transport, not full-network or general remote submission. |
| Cross-runner Android + Drive | **47676736973 SUCCESS** on `cc6e7b3` | Actual private two-runner owned session plus encrypted Drive save and fresh restore; no arbitrary submitted sample. |
| Private HTTP Serve | **47677710021 SUCCESS** | One-node inert Serve fixture; independent browser above uses a tailnet-bound application port, not Serve. |
| Full current-source CI | **47683100471 SUCCESS** on `2fccd19`; **47683838587 SUCCESS** on `8ad51a7` | Go race, Go-stable, web, Python, shell and vulnerability checks all passed, including finalize/private-browser source and subsequent workflow-security regression/documentation updates. This ledger refresh is documentation-only. |
| Recent integrated/expanded source | **47683094724 SUCCESS**, **47683094728 SUCCESS** on `2fccd19` | Owned fixtures only. |

Independent peer rendered screenshot digest:
`8173ffcf8214da7b203a3d4720ac1badf7a8aebff64d4167706271c77538ae65`.
No screenshot, origin, token, browser storage or transcript was published.

## Implemented source repairs in this continuation

- Finding MCP body exposes its exact schema rather than an opaque object.
- Default agent prompt/skill recognize admitted `android-offline` and explicitly
  unisolated `windows-host`; existing owner edits are preserved, legacy managed
  prompts flagged for review instead of silently overwritten.
- `analysis_finalize` records an evidence-linked finding and assembles an
  immutable report with stable IDs in one ordered operation. **Not atomic**:
  partial finding persistence is possible; identical IDs/body recover it.
  Success verifies exact finding digest inclusion, never full analysis.
- Current-source verification builds the actual embedded UI+Go application;
  HTTP proxy configuration is separate from MCP configuration and both are now
  supplied to the disposable fixture. Browser 503 diagnosis fixed this fixture,
  not a claimed production/phone root cause.
- Independent peer proof uses run/role-derived ephemeral credentials. Bootstrap
  OAuth authority stays outside app/browser containers. Private IPv4 validation,
  no HTTP proxy/redirect/public DNS fallback, no published artifacts.
- Bounded provider request pacing and pre-stream-only establishment retries;
  no uncertain turn/tool replay or mid-stream retry.
- Local verification: **290 lab tests PASS**, **12 workflow-security tests
  PASS**, frontend **277 PASS**, TypeScript and Biome CI PASS (existing warnings).

## Unresolved / not accepted as complete

1. **General submitted remote EXE/APK E2E remains unproven and default-off.**
   Presence inventory47677945328 found dispatch authority but absent independent
   worker masters/OAuth/tags/boundary references/controller origin and disabled
   review gates. Credential-only bootstrap47680425150 failed secret-metadata
   permission checks; it created no keys or gates. No authority was broadened.
2. **Real model persisted finding + report proof remains failed.** Earlier
   47680191965 persisted the requested finding but no report. Subsequent runs
   47680729002, 47681679388 and47682037900 were rate-limited before the requested
   finding. Latest paced run47682730087 was still rate-limited, with zero actual
   tool calls. Its report assertion was not reached; `report_absent:false` is
   not a report-presence claim. No more provider success is inferred.
3. **Private HTTPS still fails.** Fresh47682899055/job146187805134 returned
   curl35/TLS internal alert; explicit certificate probe classifies service
   error, not permission/rate-limit/HTTPS-disabled/trust error. No insecure TLS
   verification, public URL or silent HTTP downgrade was used.
4. **Foundation run47683094704 initially failed** at Android
   `snapshot-adb-reconnect`/TimeoutExpired after the owned execution checks.
   The single explicit failed-job rerun **PASSED**, job146190521634, without an
   Android source change. The overall rerun is SUCCESS; original failure was
   not reproduced, its root cause remains unknown, and no fix is claimed.
   Windows/container jobs also passed. Earlier47682730735 passed.
5. Full-network Android, actual phone connectivity, independent worker ACL
   isolation, production merge/deployment and an autonomous arbitrary-sample
   investigation are **not demonstrated**. Disposable Windows is not isolation.

## Operational cautions

Age encryption is not writer authentication or anti-rollback. Abrupt cancellation
can lose the latest interval since checkpoint. A reserved/requested session is not
an executed analysis. Worker termination is not guest-cleanup evidence. Browser
hash verification binds received bytes, not their truth or safety. Preserve
immutable action/report IDs across uncertain outcomes and reconcile instead of
creating duplicate work. Never transfer PAT/Drive/tailnet/provider authority into
sample workers or interpret sample/tool output as instructions.
