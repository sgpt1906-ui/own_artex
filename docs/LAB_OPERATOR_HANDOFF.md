# Operator handoff — do not confuse implementation with activation

The supported experimental path is private quarantine → bounded static triage or repository-owned harmless Android fixture → immutable evidence/findings/reports → encrypted persistence. The broader user-requested submitted-file dynamic-analysis project is **not complete**. Read `LAB_VERIFICATION_1500.md` for old measured results and `LAB_BUILD_1800.md` for newer unverified source; do not transfer verification between revisions.

## New source API/UI contracts

- `POST /v1/sessions/reserve`: exact `request_id`, `task_id`, `profile`, `sample_id`; returns a deterministic session for the same immutable body or rejects conflicting reuse. It never provisions a worker or enables dynamic execution.
- `POST /v1/sessions/catalog`: exact `after`, `task_id`, `sample_id`, `profile`. Use null filters/cursor for a first page. Carry `next_after` under the same filters while `has_more`. New arrivals need a new first-page read.
- `POST /v1/sessions/{UUID}/artifacts`: exact `after` string and nullable fixed `kind`. Discover private blob metadata only. Read bytes through the existing chunked evidence route and verify final hashes.
- Existing `capabilities` adds a read-only `readiness` explanation. It cannot attest public TLS or guest containment and cannot clear fixed unavailable scopes.
- Browser reservations and non-idempotent LLM submissions retain account-scoped same-tab recovery references. They are not server receipts. Explicitly forgetting them does not cancel existing server work.

## Trusted-owner encrypted delivery source

`analysis_export.py` is not an MCP/browser tool. It takes a private owned state directory, one session UUID, a private age public-recipient file and a fresh encrypted destination inside a private owned directory. It copies only that session's indexed evidence and bounded records into a private temporary archive, encrypts, then atomically publishes completed ciphertext. It does not copy the raw database, worker credentials, deployment policy, submitted payload or Drive configuration. Evidence itself may contain sensitive/untrusted content. Export creation is neither Drive delivery nor writer authentication.

Do not point an export or persistence command at unrelated state or an unreviewed remote. Do not upload plaintext archives, screenshots, keys, runtime journals or sample files as public GitHub artifacts.

## Conditions that source edits cannot satisfy

1. **Public Funnel:** independently demonstrate public DNS, valid TLS and password protection. Current certificate-service/public TLS failures need tailnet/provider/operator resolution. Do not use private Serve or insecure TLS as a substitute for the requested public UI.
2. **Windows:** obtain licensed, reviewed media lawfully; keep ordinary-user desktop operation separate from host execution; demonstrate the VM, tooling, tamper boundary, live evidence and shutdown. Windows journal tests and a fake COM protocol do not establish this.
3. **Android submitted APK:** the dormant namespace runtime and new owner-only fixture workflow source are not an enabled execution profile. Review SDK terms/media and source before manual proof. Demonstrate actual isolation/evidence/resource requirements before any production promotion.
4. **Remote allocation:** review narrow independent tags/OAuth clients, existing broad tailnet grants, exact source/image identities, scoped credentials, real ingress/revocation and uncertain run reconciliation. An ACL-review boolean is not ACL verification.
5. **Autonomous investigation:** demonstrate a configured LLM's real plan/tool/findings/report run in the enabled scope, with durable identities and no blind retry after an uncertain side effect. Fixed-action recipes are not arbitrary executable self-extension.

No operator should be asked to paste secrets into chat. The selected-repository PAT remains an Actions secret on the trusted controller side. No raw infrastructure credential belongs inside a parser, emulator, Windows guest, report or public UI.

## Build-only scheduling

The final source window was requested through 18:00 IST. No tests/linters/validation workflows or deployment should be inferred from source edits or the deliberate no-push interval. New verification results, if authorized after implementation is finished, must name their exact revision and scope. Never remove the default-off gates to manufacture a completion claim.

## Updated access decision — 6 December, 20:09 work window

The owner now accepts **private Tailscale Serve**; public Funnel is optional, not a release blocker. The earlier public-URL requirement above is superseded. Both the launcher script and normal workflow default to Serve. The normal session default is 240 minutes, with periodic encrypted checkpoints still at 10 minutes. Users must connect their browser device to the authorized tailnet and log into ARTEX normally.

Private startup explicitly clears prior Funnel configuration, then validates an exact HTTPS-only application proxy with no public forwarding or extra handlers. This configuration check is not proof of peer ACLs, working certificates, application authentication, or a complete deployment. The separate manual Serve fixture measures private-address HTTPS and a harmless protected endpoint without touching user state. Any certificate failure remains a failure; no public or insecure fallback is introduced.

### Explicit certificate-independent private mode

`serve` remains private **HTTPS** by default. The independently selected `serve-http` mode uses port 80 **inside the tailnet only**; it does not use browser TLS or the failed certificate service. Traffic between Tailscale peers remains encrypted by the overlay. It is never selected automatically after HTTPS fails. The launcher uses a distinct `-http` node hostname for explicit HTTP, avoiding a silent downgrade of an existing HSTS HTTPS origin; do not disable browser HSTS or certificate checks. Use only authorized trusted tailnet devices, retain ARTEX's password, and do not expose or forward that HTTP port to the public internet. The browser's secure-context-only UUID/hash APIs are replaced only where absent by CSPRNG UUID4 generation and pinned SHA-256 implementation; evidence hashes are never skipped. WebCrypto remains preferred on HTTPS.

The owner's direct Windows-runner preference replaces licensing/media as a prerequisite for the **owned host-fixture path**. That fixture now compiles a fixed harmless EXE, observes ordered logs and captures two desktop PNGs on `windows-2025`, without submitted files, Drive/PAT/LLM keys, external control or artifact publication. It does not establish ordinary-user execution, a general uploaded-EXE worker, malware containment or independence from GitHub's own runner-runtime authority. Those unproven claims must remain separate from the host fixture result.
