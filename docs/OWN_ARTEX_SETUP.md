# own_artex Setup & Operations Guide

Follow these one-time steps to configure encrypted Google Drive backups, private Tailscale access (default `serve-http`; public Funnel is optional), and GitHub Actions Secrets/Variables for `sgpt1906-ui/own_artex`.

> **Current restart gate (December 7):** the prior session has ended and its old
> URL is not live. Drive capacity was below one snapshot; free sufficient space
> or approve a scoped cleanup before starting another stateful session. New
> application/capability source remains untested and undeployed. See
> [delivery status](DELIVERY_STATUS_2026-12-07.md) and the storage sections below.

> **Public vs. Private Repository Note**
> Check **Settings → General → Danger Zone** if you intend for `sgpt1906-ui/own_artex` to be public or private.
> On a **public** repository, leave `show_url_in_summary` as `false` when launching `Run ARTEX Session (6h)`—your active Tailscale URL is written privately to Google Drive (`own_artex_state/current-url.txt`) instead of appearing in public GitHub Actions logs, and ARTEX login password authentication is always enforced before Tailscale starts.

---

## Step 1: Generate an `age` Encryption Keypair (Local Machine)

Install `age` on your local machine and generate a dedicated snapshot keypair:

```bash
age-keygen -o artex-snapshot.key
```

The output file contains:
- **Public recipient** (`# public key: age1...`) → save as secret `ARTEX_SNAPSHOT_AGE_RECIPIENT`
- **Private identity** (`AGE-SECRET-KEY-1...`, or the full file contents) → save as secret `ARTEX_SNAPSHOT_AGE_IDENTITY`

Keep a backup copy of `artex-snapshot.key` in your password manager. Without it, encrypted Drive snapshots cannot be decrypted.

---

## Step 2: Configure `rclone` for Google Drive (Local Machine)

1. Install `rclone` locally and run:
   ```bash
   rclone config
   ```
2. Create a new remote named **`gdrive`** with storage type **`drive`** (Google Drive), complete the OAuth browser login, and verify access:
   ```bash
   rclone lsd gdrive:
   rclone mkdir gdrive:own_artex_state
   ```
3. Locate your config file (`rclone config file`) and copy its full contents—this goes into secret `ARTEX_DRIVE_RCLONE_CONFIG`.

---

## Step 3: Configure Private Tailscale Access & Auth Credentials

1. For default **`serve-http`**, connect your client device (including your phone)
   to the permitted tailnet, enable **MagicDNS**, and allow that client to reach
   the ARTEX node on **TCP 80** under your tailnet policy. Use the exact generated
   **`http://`** address, not an old `https://` bookmark. Transport is encrypted by
   Tailscale, but this is not browser TLS. An authenticated peer check is not
   proof that your own phone has the correct client/DNS/ACL configuration.
2. Only if explicitly selecting private HTTPS **`serve`** or public HTTPS
   **`funnel`**, enable **HTTPS Certificates** in the
   [Tailscale Admin Console](https://login.tailscale.com/admin/dns) and resolve
   certificate provisioning failures before relying on that mode. There is no
   silent TLS downgrade. **Funnel is public exposure**, not required for private
   access. For Funnel only, ensure `tag:artex` has the `funnel` node attribute
   (private modes still need their own appropriate ACL/tag policy):
   ```json
   {
     "tagOwners": {
       "tag:artex": ["autogroup:admin"]
     },
     "nodeAttrs": [
       {
         "target": ["tag:artex"],
         "attr": ["funnel"]
       }
     ]
   }
   ```
3. Choose **one** authentication method:
   - **Recommended (`TS_OAUTH_CLIENT_ID` + `TS_OAUTH_CLIENT_SECRET`):** Create an OAuth Client in Tailscale Admin → **Settings → OAuth clients** with scope **`auth_keys`** (write) and **`devices:core`** (write) tagged `tag:artex`. This automatically cleans up stale offline `artex` nodes and mints a fresh ephemeral key each run.
   - **Simpler alternative (`TS_AUTHKEY`):** Generate a reusable, ephemeral auth key under **Settings → Keys** tagged `tag:artex`.

---

## Step 4: Add GitHub Actions Secrets & Variables

Open your repository on GitHub: **Settings → Secrets and variables → Actions**.

### Required Repository Secrets (**Secrets** tab)

| Secret Name | Value | Notes |
| :--- | :--- | :--- |
| `ARTEX_ADMIN_PASSWORD` | Your ARTEX login password | **Must be 12–72 bytes** (enforced by ARTEX `server/auth.go`). Username in the UI is `ARTEX`. |
| `ARTEX_DRIVE_RCLONE_CONFIG` | Full text of `rclone.conf` | Must define the `gdrive` remote. |
| `ARTEX_SNAPSHOT_AGE_IDENTITY` | `AGE-SECRET-KEY-1...` | Private key from `artex-snapshot.key`. |
| `ARTEX_SNAPSHOT_AGE_RECIPIENT` | `age1...` | Public key from `artex-snapshot.key`. |
| `TS_OAUTH_CLIENT_ID` | Tailscale OAuth client ID | Recommended (pair with `TS_OAUTH_CLIENT_SECRET`). |
| `TS_OAUTH_CLIENT_SECRET` | Tailscale OAuth client secret | Recommended (pair with `TS_OAUTH_CLIENT_ID`). |
| `TS_AUTHKEY` | `tskey-auth-...` | Required only if not using OAuth client credentials. |

### Recommended LLM Secrets (**Secrets** tab)

| Secret Name | Value | Notes |
| :--- | :--- | :--- |
| `NUMES_API_KEY` | Primary `https://api.numes.ai/api/v1` API key | Used when `apply_numes_config` is `true` (default). |
| `EXTRA_API_KEYS_JSON` | JSON array of additional failover keys/profiles | Optional. Supports strings (`["sk-key2", "sk-key3"]`) or objects (`[{"name":"numes-key-2","api_key":"sk-..."}]`). Added to ARTEX's `llmpool` with `llm_pool_enabled: true`. |

### Optional Repository Variables (**Variables** tab)

| Variable Name | Default | Description |
| :--- | :--- | :--- |
| `ARTEX_DRIVE_REMOTE` | `gdrive:own_artex_state` | Drive remote & folder path for snapshots, stop signal, and `current-url.txt`. |
| `ARTEX_DRIVE_RETENTION` | `24` | Number of historical snapshots retained in Drive. |
| `TS_HOSTNAME` | `artex` | Tailscale node hostname; use the generated URL's exact scheme for the selected mode, not a guessed HTTPS address. |
| `TS_OAUTH_TAG` | `tag:artex` | Tailscale ACL tag assigned to ephemeral OAuth keys. |

---

## Step 5: Build Images & Start Your First Session

1. **Build & Push GHCR Images:**
   - Merge or push to `main`, or go to **Actions → Build & Push Images → Run workflow**.
   - Confirm all 4 images (`own_artex`, `own_artex-runner`, `own_artex-worker`, `own_artex-egress-proxy`) succeed.
   - *(If the repository is public and you want public GHCR pulls, make sure the packages inherit repo visibility in GitHub Packages; inside `run-artex.yml`, `GITHUB_TOKEN` authenticates automatically regardless.)*

2. **First Boot (`confirm_fresh_install: true`):**
   - Go to **Actions → Run ARTEX Session (6h) → Run workflow**.
   - On the **very first run** (when `gdrive:own_artex_state` has no snapshots yet), set **`confirm_fresh_install`** to **`true`**.
   - On **all subsequent runs**, leave **`confirm_fresh_install`** as **`false`** so the workflow refuses to start empty if Drive is unreachable or a snapshot is corrupted.

3. **Connect to ARTEX:**
   - Read your live URL privately from Google Drive (`own_artex_state/current-url.txt` or `rclone cat gdrive:own_artex_state/current-url.txt`).
   - Log in with username **`ARTEX`** and your `ARTEX_ADMIN_PASSWORD`.

4. **Checkpoints & Clean Shutdown:**
   - Every **10 minutes**, an encrypted checkpoint (`pg_dump` + `data/` + `keys/` + `skills/`) is pushed to Google Drive while scans continue running.
   - At **345 minutes** (5h 45m), the workflow automatically closes Tailscale, stops `artex`, saves a final quiesced snapshot, and cleans up.
   - To stop earlier and save immediately, trigger **Actions → Stop & Save ARTEX Session → Run workflow**—the running session will detect the signal within ~15 seconds, save cleanly, and exit.


## Reliable session access (7 December 2026)

The default session access mode is now **serve-http**: private HTTP inside an
encrypted Tailscale network, without depending on the failing certificate
service. This is not public access and not browser HTTPS. No HTTPS verification
is disabled, and selecting HTTPS explicitly will still require working TLS.

1. Open Run ARTEX Session in GitHub Actions. For the unmerged custom build,
   select branch `arena/e83b5908-own-artex` and enable performance_host_mode.
2. Choose `serve-http`, keep the URL out of public summaries, and wait for
   the session watch-loop step. Restore/build can take several minutes.
3. On the computer/phone, connect Tailscale to the same tailnet and enable its
   DNS/MagicDNS support. The device must be permitted to reach the server's
   tag on TCP/80 by the tailnet access policy. A logged-in Tailscale app alone
   does not prove that permission.
4. Read `own_artex_state/current-url.txt` privately in Drive. Use the **new**
   `http://...-http....ts.net` URL exactly, not an old saved HTTPS URL.
   Each performance session gets a new hostname.
5. Log in with ARTEX's configured administrator password. Do not paste that
   password or provider keys into GitHub logs, issues, or this chat.
6. The link stops serving after Stop & Save or session expiry. Check the run's
   status before treating a saved Drive link as live.

Independent desktop Chromium has reached/authenticated/rendered this access
mode. Your own phone's connectivity and tailnet ACLs require a real device
observation; server-side success cannot prove those client-side conditions.

## Four-key Numes setup (implemented source; not yet deployed/validated)

Add secrets NUMES_API_KEY_1 through NUMES_API_KEY_4 in GitHub repository Actions
secrets. Keep them out of chat, code and workflow input text. The legacy
NUMES_API_KEY remains a slot-1 fallback. With apply_numes_config enabled,
bootstrap upserts stable managed profiles and enables the existing pool settings.

Optional numes_role_keys explicitly binds Auto/Planner/Worker/Pentest to slots
1/2/3/4; it is off by default to preserve existing owner bindings. This is not a
four-way load balancer. Optional NUMES_MODEL, NUMES_CONTEXT_WINDOW_K,
NUMES_MAX_TOKENS, NUMES_RATE_PER_SECOND and NUMES_RATE_PER_MINUTE repository
variables override the template with values verified against your provider.
Keys and limits are not automatically checked against the provider during setup.

### Snapshot upload failure boundary

Session run `47828122064` passed the independent access check earlier but ended
with failed periodic and final Drive uploads on December 7. Its latest runtime
state is **not confirmed durable**; do not equate the earlier successful restore
or access proof with a successful final save. The provider failure cause has not
been established from the available logs. Do not assume that session is live.

New source retains the age-encrypted main snapshot plus checksum in private
`/tmp/artex-snapshot-recovery` before attempting upload (override with
`ARTEX_SNAPSHOT_RECOVERY_DIR`). It removes that pair only after publishing the
remote snapshot. This is not an alternative remote backup: ephemeral runner
disposal still destroys local recovery copies. No plaintext, identity key or
credential is placed there; no GitHub artifact upload is enabled. An owner must
retrieve ciphertext before disposal or provide an approved durable recovery
volume. Analysis-state persistence is separate and is not covered by this main
snapshot recovery copy. This change is source-only and unvalidated.

#### Confirmed session storage blocker (December 7, 19:20 IST)

The owner-dispatched session-only diagnostic `47834783227` succeeded without
starting ARTEX. It reported 281,152,385 free bytes out of 16,106,127,360 total;
8,028,675,143 bytes were in trash. A non-secret run-scoped upload and exact-file
cleanup succeeded. The latest main snapshot is 322,497,003 bytes, larger than
available capacity. This establishes a storage blocker independently of tailnet
access or authentication. Do not empty the user's trash automatically.

Drive `latest.json` still points to `20261207T132940Z-47828122064`, a periodic
checkpoint published at about 19:00 IST. The matching archive exists and its
listed size agrees with the pointer. This was metadata inspection, not download,
checksum verification, decryption or restore verification. Changes after that
checkpoint are not confirmed saved.

New startup and pre-upload checks require two estimated main snapshots plus
64 MiB headroom (712,102,870 bytes for the current snapshot). They fail closed
if quota or existing pointer metadata cannot be read. This is a minimum reserve,
not a guarantee against growth or concurrent account usage; analysis evidence
requires additional capacity. The first-install estimate is 256 MiB per main
snapshot. The check does not delete snapshots or empty trash. Owner action is
required to free quota or configure an approved Drive remote with sufficient
capacity. Seven mocked session-capacity cases passed under the explicit
session-fix testing exception; no integrated application tests/builds ran.

Retention deletes old snapshots through rclone's normal Drive behavior, which
can move them to trash instead of reclaiming quota. Review retention and account
capacity together; never infer that a successful retention pass freed bytes.

#### Task-local package trees across restore

The restore validator now allows normal npm-style `../package/cli.js` symlinks
only when the normalized target remains within the same task directory (or the
same bundled skill for skill links). It rejects absolute links, cross-task or
cross-root links, link chains/pivots, members beneath links, special files and
duplicate member paths. Hard links must refer to an archived regular file within
the same boundary. This does not establish that task content is trustworthy.
Python acquisitions now request copied virtual-environment interpreters rather
than absolute system-interpreter symlinks; existing old absolute links are not
silently rewritten. Interpreter/OS ABI compatibility remains a provisioning
concern, not a restore guarantee.

Bundle extraction uses Python's data filter where available; older Python gets
the same prior archive validation plus stripped ownership/set-id metadata. A
synthetic npm link was extracted and read as inert text, never executed. The
session-only suite now has **20 passing cases**, including storage headroom and
link/escape checks. The initial attempt exposed the sandbox's older Python not
supporting the `filter` keyword; the compatibility fallback was added and the
suite rerun successfully. This does not validate acquired tools or the integrated
application. No broader tests/builds/deployments ran.

Capacity reservation is two main snapshots plus 64 MiB **before startup**, but
one actual encrypted snapshot plus 64 MiB before each upload. The upload must be
able to consume the reserve startup made for it; requiring two again at final
save would wrongly reject an upload that fits. Capacity is still not reserved
against other account users, and trash-based retention still requires quota
maintenance. The optional storage watch reads quota for at most 1800 seconds,
never starts ARTEX and does not share the live-session writer lock.

#### Optional future retention that actually reclaims storage

The session input `permanent_snapshot_retention` defaults to **false**. Selecting
true is explicit owner authorization for irreversible removal of expired,
strictly named ARTEX main snapshots beyond `ARTEX_DRIVE_RETENTION`; the just
published active snapshot is always protected. The equivalent manual save flag
is `--permanent-retention`. Unrelated names, folders, analysis evidence and the
Drive trash as a whole are outside this feature's scope. It never invokes
rclone cleanup or Drive empty-trash. Deletion errors do not invalidate an already
published snapshot pointer, and private provider error bodies are not printed.

This affects future expiry of non-trashed snapshots; it does **not** reclaim
already trashed backups. Existing trash still requires separately scoped owner
approval/action. Metadata-only inspection found old trashed ARTEX archives in
the snapshot folder, so a cleanup need not touch unrelated Drive items. No
permanent deletion was performed. Three additional mocked session-retention
safety cases passed (23 session-only cases total); no remote deletion was used
for those tests and no application/acquisition tests ran.
