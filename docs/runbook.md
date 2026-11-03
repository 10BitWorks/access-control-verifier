# Operations Runbook

## EMQX Configuration

### Rule Engine & HTTP Connector

Readers publish SUN auth tuples over MQTT; the verifier receives them over HTTP
via an EMQX rule + connector (the verifier itself only **subscribes** to
`access/+/presence` and **publishes** decisions/ACLs — it does not subscribe to
auth topics).

1.  Open the EMQX Dashboard.
2.  Navigate to **Integration** -> **Connectors**.
3.  Create a new HTTP Connector:
    *   **Name:** `access_verifier`
    *   **Base URL:** `http://access-control-verifier:8000` (the service binds
        `:8000`; `compose.yaml` maps host `:8001` -> container `:8000`)
    *   **Method:** `POST`
    *   **Headers:**
        *   `Content-Type: application/json`
        *   `x-emqx-secret: <EMQX_SHARED_SECRET>` — **required**; the verifier
            returns `401` for any request whose `x-emqx-secret` does not equal
            its configured `EMQX_SHARED_SECRET`

    > **Cross-host deployments (current production topology):** when EMQX and
    > the verifier run on different hosts (broker LXC vs the docker LXC), the
    > container hostname does not resolve from the broker — the rule fires but
    > every HTTP request fails silently. Put the full routable URL, path
    > included, in the connector instead:
    > `http://<verifier-host>:8001/v1/auth` (deployed:
    > `http://10.7.1.25:8001/v1/auth`, connector name `verifier`) and omit the
    > `Path` on the rule action.

4.  Navigate to **Integration** -> **Rules**.
5.  Create a new Rule:
    *   **Name:** `gate_auth`
    *   **SQL:** `SELECT * FROM "access/+/auth"`
    *   **Action:** Select the `access_verifier` HTTP Connector created above.
    *   **Path:** `/v1/auth`
    *   **Body:** `${payload}`

> **Topic:** readers publish to `access/<id>/auth`, so the rule **must** match
> `access/+/auth`. Earlier revisions of this runbook used `door/+/tap`, which no
> component publishes — a rule on that topic silently receives nothing.
>
> **Payload:** the rule forwards the raw JSON body unchanged. The verifier
> deserializes exactly `{"reader","uid","counter","cmac"}` with
> `deny_unknown_fields`, so all four keys must be present and no extra keys may
> be added.
>
> **Deployed rule variant (verified 2026-10-11):** the production rule (name
> `verifier`) instead maps the reader from the MQTT client id —
> `SELECT clientid as reader, payload.uid as uid, payload.counter as counter,
> payload.cmac as cmac FROM "access/+/auth"` — so each device's MQTT client id
> MUST equal its device id. Verify over SSH with `emqx ctl rules list` /
> `emqx ctl rules show <id>`; trace rule execution with
> `emqx ctl trace start ruleid <id> <file>`. Note: EMQX's default ACL denies
> subscribing to exactly `#` — always test with specific topic filters.

## EMQX device onboarding

Onboard one MQTT device (door reader or card writer) by creating its broker
credential (username = device id, random 32-char password) and its topic ACL.

Broker: EMQX 6.x, REST API base `http://localhost:18083` by default — point
`EMQX_API_URL` at your deployment. Credentials are never stored in this repo.

### Option A — `emqx-device` helper (convenience)

Dry-run (default; prints a JSON plan, no broker contact; password appears
exactly once inside the plan):

```bash
cargo run --bin emqx-device -- --device-id gate-07                 # gate role
cargo run --bin emqx-device -- --device-id writer-02 --role writer  # writer role
```

Inspect the printed plan (two `POST` steps: create built-in-DB user, create
username-scoped ACL rules), then apply it:

```bash
export EMQX_API_KEY=...            # API key, or combined key:secret
export EMQX_API_SECRET=...         # optional; HTTP Basic with EMQX_API_KEY
cargo run --bin emqx-device -- --device-id gate-07 --apply
```

- Roles: `gate` (default) = `access/{id}/auth`,`presence` publish +
  `access/{id}/cmd`,`acl` subscribe; `writer`/`both` add
  `writer/{id}/job` publish + subscribe.
- Exit codes: `0` success, `1` broker request failed (nothing reported as
  applied), `2` `EMQX_API_KEY` missing.
- The generated password is printed once — record it in the device
  provisioning system, it cannot be retrieved later.
- `--api-url` / `EMQX_API_URL` overrides the broker URL; `--help` documents
  everything.

The helper is convenience only; it is not part of the verifier service. If it
is unavailable or fails, use Option B.

### Option B — manual EMQX Dashboard procedure (AUTHORITATIVE FALLBACK)

This GUI procedure is the authoritative way to onboard a device; the helper
only automates these exact steps.

1. Open the EMQX Dashboard (`https://<emqx-host>:18083`) and sign in.
2. **Authentication (credential):**
   1. Left nav: **Access Control → Authentication**.
   2. Ensure an authenticator with **Mechanism: Password-Based** and
      **Backend: Built-in Database** exists in the chain. If not: **Create** →
      select *Password-Based* + *Built-in Database* → save (defaults are fine).
   3. In the authenticator's row open **Actions → Users** (or **Built-in
      Database → User Management**).
   4. **Add User**: *User ID* = the device id (e.g. `gate-07`), *Password* =
      a generated 32-character alphanumeric password, *Is Superuser* = off.
      Confirm with **Add**.
3. **Authorization (topic ACL):**
   1. Left nav: **Access Control → Authorization**.
   2. In the **Built-in Database** backend row click **Permissions**.
   3. Add one rule per topic (Scope = **Username**, Username = the device id,
      Permission = **Allow**):

      | Action         | Topic                    | For roles      |
      | -------------- | ------------------------ | -------------- |
      | Publish        | `access/<id>/auth`       | all            |
      | Publish        | `access/<id>/presence`   | all            |
      | Subscribe      | `access/<id>/cmd`        | all            |
      | Subscribe      | `access/<id>/acl`        | all            |
      | Publish        | `writer/<id>/job`        | writer, both   |
      | Subscribe      | `writer/<id>/job`        | writer, both   |

4. **Verify:** connect with the device id as username and the recorded
   password (e.g. `mosquitto_sub -h <emqx-host> -p 8883 --cafile ca.crt -u
   '<id>' -P '<password>' -t 'access/<id>/cmd'`) and confirm a publish to
   `access/<id>/auth` succeeds while a topic outside the ACL is rejected.

Notes:

- Equivalent REST calls the helper makes (EMQX v5 API):
  `POST /api/v5/authentication/password_based%3Abuilt_in_database/users` and
  `POST /api/v5/authorization/sources/built_in_database/rules/users`.
  Re-running the REST *create* calls appends; the GUI flow is idempotent per
  user/topic (edit instead of re-adding on re-onboarding).
- API keys are managed under **Dashboard → API Key Management**; store
  `EMQX_API_KEY`/`EMQX_API_SECRET` in the environment only, never in git.

## Tag Provisioning (OTA tap-to-enroll)

A blank NTAG 424 DNA is provisioned **on the reader itself**: the admin arms a
wildcard job, a member taps their blank tag on a writer-role KeyGate node, and
the node writes the member's diversified key + SUN configuration over the air,
then reports done. No PC/SC reader, no phone app.

**Scanned NDEF URL** (firmware `ea1a182`, 2026-10-23): new keys carry
`https://keys.10bitworks.org/?uid=&c=&cmac=` — a phone tap lands on the
self-service portal (anonymous scans hit login, members land on `/me`).
Previously keys carried the dead legacy `10bitworks.org/k` path.

### MQTT contract (writer protocol)

| Topic (writer `{id}` = device id) | Direction | Payload |
| --- | --- | --- |
| `writer/{id}/job` | verifier → node | Initial arm: `{"uid":"","key":"","sun_config":{"key_version":1,"cmac_bytes":8},"job_id":"<32hex>","expires_at":"<rfc3339>"}` (wildcard) — or the same with a populated `uid`/`key` for fixed-uid jobs |
| `writer/{id}/job` | verifier → node | Claim reply for a wildcard tap: `{"uid":"<14hex>","key":"<32hex diversified>","job_id":"<32hex>","expires_at":"…"}` |
| `writer/{id}/claim` | node → verifier | `{"job_id":"<32hex>","uid":"<14hex>"}` (QoS 1) — sent when a wildcard-armed node sees a tap |
| `writer/{id}/done` | node → verifier | `{"job_id":"<32hex>","ok":true,"counter":N}` or `{"job_id":"<32hex>","ok":false,"error":"…"}` (QoS 1) |

Notes:

- Jobs are **single-use and short-lived** (TTL ≤ 120 s, server-side) and are
  never retained on the broker.
- The node also enforces its own 90 s arm window; a claim that is not answered
  within 15 s fails the job explicitly. A job whose arm window lapses without a
  tap is **not** reported — the server-side TTL lapses on its own.
- The diversified per-tag key (`AES-CMAC(master, 0x01 ‖ uid)`) is the only key
  material that ever leaves the verifier; the master key does not.

### Device roles

A node only acts on jobs when its device role is `writer` or `both`:

```bash
curl -H "Authorization: Bearer $ADMIN_BEARER_TOKEN" \
     -H 'Content-Type: application/json' \
     -d '{"role":"writer"}' \
     http://<verifier>/admin/api/devices/keygate1/role
```

### Arming via the admin UI

1. Open `/admin` (Authentik-proxied or bearer token).
2. **Provisioning (Tap-to-Enroll)** section: pick the writer device and the
   member, leave *Wildcard* checked, click **Arm writer**.
3. The panel polls every 2 s: `armed (waiting for tap)` → `tag captured
   (<uid>)` → gone (enrolled / cancelled / expired).
4. Tap the blank NTAG 424 on the writer node. The node beeps: three rising
   tones = armed, ascending triple = provisioned.
5. The tag is immediately enrolled (`tags` table, active) — a second tap now
   grants access like any provisioned tag.

Curl equivalent (uses the same admin middleware as `/v1/jobs` on the writer
API — see below):

```bash
curl -H "Authorization: Bearer $ADMIN_BEARER_TOKEN" \
     -H 'Content-Type: application/json' \
     -d '{"member_key":"<member>","device_id":"keygate1","ttl_secs":120}' \
     http://<verifier>/admin/api/jobs
```

Track/cancel:

```bash
curl -H "Authorization: Bearer $ADMIN_BEARER_TOKEN" \
     http://<verifier>/admin/api/jobs/pending?device=keygate1
curl -X DELETE -H "Authorization: Bearer $ADMIN_BEARER_TOKEN" \
     http://<verifier>/admin/api/jobs/<job_id>
```

The machine-facing `POST /v1/jobs` (bearer `ADMIN_BEARER_TOKEN`) is unchanged
and still publishes the initial arm payload itself; the admin routes wrap the
identical store/protocol operations so a proxied browser session can drive
them.

### Key-0 note

Provisioning authenticates with **factory key 0** (all zeros) and changes only
application key 1 (the SUN/CMAC key). Key 0 is never modified, so a tag can be
re-provisioned by arming a new job. The NDEF file is written while it is still
openly writable, then locked (`write = no access`, `change = key 0`) as part of
the SDM file settings.

## Key Management

### Generating a Master Key

Generate a secure 16-byte hex string:

```bash
openssl rand -hex 16
```

### Key Rotation

Update `MASTER_KEY` in the `.env` file (`main.rs` reads the env var `MASTER_KEY`)
and increment `key_version`.

## Backup and Restore

### Backup

```bash
sqlite3 data/access.db ".backup 'data/backup-$(date +%Y%m%d).db'"
```

### Restore

```bash
cp data/access.db data/access.db.bak
cp data/backup-YYYYMMDD.db data/access.db
```

## Monitoring

Register the verifier in Uptime Kuma to monitor the health endpoint: `GET /healthz`.

## Self-service portal

The access verifier includes a self-service NFC key portal (`/me`) with Authentik OIDC authentication.

### Environment variables

- `AUTHENTIK_ISSUER`: OIDC per-app Issuer URL, e.g. `https://auth.10bitworks.org/application/o/keygate-portal/` (not the domain root — domain-level discovery 404s). Since 0.3.1 the ID-token `iss` check accepts the issuer with or without a trailing slash (`from_env` trims for URL construction; Authentik's token `iss` carries the slash). Do **not** reuse `AUTHENTIK_URL` (which is the Authentik REST API base for member sync).
- `AUTHENTIK_CLIENT_ID`: Confidential OAuth2/OIDC Client ID.
- `AUTHENTIK_CLIENT_SECRET`: Confidential OAuth2/OIDC Client Secret.
- `PUBLIC_URL`: Publicly accessible base URL for the portal (e.g. `https://keys.10bitworks.org`). Redirect URI registered in Authentik must be `{PUBLIC_URL}/auth/callback`. Cookie `Secure` attribute is set when `PUBLIC_URL` begins with `https://`.
- `SESSION_SECRET`: Secret key for HMAC-SHA256 signing of the `keygate_session` JWT cookie.
- `SESSION_LIFETIME_HOURS`: Cookie session duration in hours (defaults to `12`).
- `ADMIN_ROLE`: Authentik role or group name granting access to the `/admin` dashboard (defaults to `Onboarder`).
- `SLACK_WEBHOOK_URL` (optional): Slack incoming-webhook URL. When set, a
  member-reported lost key (SUN tap page → "Report Lost Key") posts an alert
  to that channel. Unset/empty disables the notification (revocation still
  happens; a warning is logged).

If OIDC environment variables are unset, portal routes render a "not configured" notice, and `/admin` continues functioning with bearer token authentication for backwards compatibility.

### Authentik Application Requirements

1. **Client Type**: Confidential.
2. **Grant Type**: Authorization Code with PKCE (S256).
3. **Redirect URI**: `{PUBLIC_URL}/auth/callback` (e.g. `https://keys.10bitworks.org/auth/callback`).
4. **Scopes & Claims**:
   - `openid`, `profile`, `email`, **`roles`** (0.3.4+: the `roles` scope must
     be requested for the `KeyGate Roles` scope mapping to run at all).
   - `preferred_username` claim in ID token matching `members.member_key`.
   - `roles` (or `groups`) array claim in ID token. The `KeyGate Roles` scope
     mapping must use `request.user.all_roles()` (direct + group-inherited
     roles). `request.user.ak_roles` does not exist in authentik 2026.x — a
     mapping referencing it throws `AttributeError`, authentik silently omits
     the claim, and every user loses admin (check Events →
     `property_mapping_exception`).
5. **Admin Access**:
   - Users with `ADMIN_ROLE` (default `Onboarder`) in their `roles` or `groups` array can access `/admin` and `/admin/api/*` directly via browser session without needing a separate `ADMIN_BEARER_TOKEN`.
   - Logged-in non-admin sessions hitting `/admin` receive a 403 Forbidden page rather than an authentication loop.
   - Signed-out requests to `/admin` (non-API paths) redirect to `/` (0.3.6+).

### User Flow & Provisioning Policy

- **Self-service URL**: `GET /` redirects to `GET /me`.
- **Roster sync on first login** (0.3.6+): the OIDC callback runs a full
  Authentik sync cycle whenever the logging-in user has no roster row, so new
  members can provision immediately instead of waiting for the hourly sync.
  A failed sync never blocks the login (warn-level log).
- **Status Check**: Displays Authentik username, membership status (active/inactive and expiration date), current enrolled key card (UID, enrollment date, version — never raw key material), and recent door taps (last 25 for their UIDs).
- **Tap-to-Enroll Provisioning (`POST /me/provision`)**:
  - Arms a wildcard provisioning job for the member's account.
  - **TTL**: Exactly 60 seconds with countdown UI.
  - **Device Target**: Any keygate writer device (`device_id = "*"`). The job payload is published to all writer devices via MQTT, and binds to whichever device claims it on tap.
  - **Guards**: Session required; member record must exist; member must be active under standard grace period rules; at most one active pending job per member at a time (409 Conflict if pending).
  - **Replacement Semantics**: Tapping and enrolling a new key card automatically revokes any previous active tag for that member.
- **Revocation (`POST /me/revoke`)**:
  - Revokes only active cards belonging to the logged-in member.

### SUN tap landing page (0.4.0+)

Provisioned cards carry the NDEF SUN URL `https://keys.10bitworks.org/?uid=&c=&cmac=`.
Tapping a card on a phone opens that URL on `GET /`, which the portal serves
publicly (no sign-in — possession of a valid `(uid, counter, CMAC)` triple IS
the card):

- Invalid/unknown/bad-CMAC triples all get one identical "Unrecognized Key"
  page (no validity oracle).
- Valid taps render the member's display name, phone (when synced — see
  below), door status badge, tap counter (anti-replay: the counter is
  recorded exactly like a door tap, device id `web-tap`; rescanning the same
  link shows the stored counter with a "stale link" notice), enrollment date,
  and key version.
- **Open 10Bit Apps** → the Authentik application library
  (`https://auth.10bitworks.org/my/applications`).
- **Report Lost Key** (`POST /tap/report-lost`, same triple re-validated,
  replay-tolerant) revokes the tag instantly, writes
  `audit_log(reason=reported_lost)`, and posts to Slack when
  `SLACK_WEBHOOK_URL` is set.

**Member phone**: synced from Authentik user attributes
`civicrm.phone` (fallback `phone`). The "Login - sync Current Members from
CiviCRM" expression policy writes it (v2 policy: it also refreshes the
`civicrm.contact_id` anchor every login — critical after CiviCRM contact
merges, because a stale anchor pointing at a merged-away contact makes the
policy permanently remove the user from `Current Members`).

**Denial semantics** (0.4.0+): a tag whose member has no roster row is
`member_inactive` (the hourly sync removes rows when members leave the
Authentik group, which reads as a lapsed membership), not `unknown_member`.

### Production deployment (current)

- **Host**: LXC on `10.7.1.25` (ssh alias `link-docker`), path
  `/opt/access-control-verifier` — `compose.yaml` + `.env`, container
  `access-control-verifier`, port `8001:8000`, volume `verifier-data`.
- **Public URL**: `https://keys.10bitworks.org` — Nginx Proxy Manager container
  on `10.7.1.241` (proxy host id 36 → `10.7.1.25:8001`, wildcard
  `*.10bitworks.org` LE cert). Do **not** pin `extra_hosts` in compose to NPM tunnels:
  the container must reach `auth.10bitworks.org` via the public edge, or it hits
  NPM's own expired auth cert and discovery fails.
- **Release flow**: tag `vX.Y.Z` in this repo → `docker.yml` publishes
  `ghcr.io/10bitworks/access-control-verifier:X.Y.Z` → on prod swap the `image:`
  tag in `compose.yaml` → `docker compose pull && docker compose up -d` → wait
  for `(healthy)` in `docker ps`.
- **Current image**: `0.4.1` (SUN tap landing + lost-key reporting, admin
  Blueprint restyle, roster sync on first login, phone sync).

### OIDC gotchas

- **`ID token invalid: InvalidIssuer`** (fixed in 0.3.1): Authentik's ID token
  `iss` carries the per-app path **with trailing slash**; the validator now
  accepts both forms. Before 0.3.1 any env-vs-token slash mismatch failed at
  callback.
- **Provider grant types**: the Authentik provider must include
  `authorization_code` (+ `refresh_token`); an empty `grant_types` list makes
  authorize reject with "request is otherwise malformed".
- **Password login**: members authenticate via passkey/Slack/Gmail in the
  default flow; password login only exists in the `admin-login` flow
  (policy-gated). For E2E testing, use a test user in `authentik Admins` +
  `admin-login` flow, then remove the membership.

## Relocation Checklist

The service is fully containerized. Moving to a new location requires:

1.  Deploying the `compose.yaml` stack.
2.  Updating the MQTT broker DNS/IP in the environment.
3.  Re-establishing Tailscale/LAN connectivity.

## v2 Offline-First Reader Operations (0.5.0+)

> **MONITOR PAUSE REMINDER**: Before performing any gateway or reader restarts,
> firmware OTA updates, or broker ACL updates, pause the relevant monitors at
> `https://uptime.10bitworks.com/metrics` (using API Key `uk1_pfrCn5jYgx6KryDGOqFWmIcEaKFGDhzZC6XdAZKM`,
> HTTP Basic Auth with empty username) to prevent false alerts.

### 1. Reader Commissioning Procedure (D3)

Offline verification requires the door reader to hold the active master key in
its dedicated flash partition (`keygate`). In v2, key material never crosses
MQTT during routine taps.

1. **Gate eligibility**:
   Ensure the reader exists in `devices` with `offline_verify = 1`. In the admin UI
   (`/admin`) or via API:
   ```bash
   curl -X POST -H "Authorization: Bearer $ADMIN_BEARER_TOKEN" \
     -H "Content-Type: application/json" \
     -d '{"device_id":"keygate-frontdoor","role":"both","offline_verify":true}' \
     http://localhost:8000/admin/api/devices
   ```
2. **Initial Hello & Commissioning trigger**:
   When the uncommissioned reader boots, it publishes `keygate/v2/{id}/hello` with
   an empty `key_versions` array.
3. **Verifier Commissioning Dispatch**:
   The verifier automatically publishes the active master key version to
   `keygate/v2/{id}/commission`:
   ```json
   {"key_version": 1, "master_hex": "..."}
   ```
   *Note: This topic is ACL-locked to the verifier principal and target device clientid,
   and is published non-retained.*
4. **Verification**:
   The reader persists the key in flash and echoes `key_versions: [1]` in its next hello.
   Check `/admin` Devices table or verifier logs to confirm handshake completion.

### 2. Fleet Master Key Rotation Window (D3)

Master key rotation invalidates every physical card's diversified key and requires
a coordinated maintenance window.

1. **Pause monitors**:
   Pause door reader and access verifier monitors in Uptime Kuma.
2. **Stage dual-master support**:
   Devices support caching two master keys `{current, previous}`:
   - Configure the new master key `vN+1` on the verifier.
   - The verifier distributes `vN+1` via `keygate/v2/{id}/commission` to all
     `offline_verify = 1` readers.
   - **Gate**: Require a hello echo acknowledging `vN+1` from every reader before proceeding.
3. **Re-provision cards**:
   Re-enroll member cards at `vN+1` using the card writer and admin portal. Readers
   verify CMAC against the tag's key_version, falling back to previous version if needed.
4. **Retire previous master**:
   Once all tags are re-enrolled, decommission `vN` in the verifier.
5. **Resume monitors**:
   Unpause Uptime Kuma monitors and verify normal tap entries in the Audit Log and Tap Reports.

### 3. Retained-ACL Purge Procedure (S6)

Legacy verifier versions published retained ACL payloads to `access/{id}/acl`. In v2,
per-tag key material is never broadcast. Stale retained ACLs must be purged from the broker.

```bash
# Publish empty retained messages with QoS 1 to clear broker state
mosquitto_pub -h $MQTT_HOST -p $MQTT_PORT -u $MQTT_USERNAME -P $MQTT_PASSWORD \
  -t "access/keygate1/acl" -r -n -q 1

mosquitto_pub -h $MQTT_HOST -p $MQTT_PORT -u $MQTT_USERNAME -P $MQTT_PASSWORD \
  -t "access/keygate-frontdoor/acl" -r -n -q 1

# Purge legacy presence retained topic if cleaning up retired reader
mosquitto_pub -h $MQTT_HOST -p $MQTT_PORT -u $MQTT_USERNAME -P $MQTT_PASSWORD \
  -t "access/keygate1/presence" -r -n -q 1
```

Verify via subscriber that retained messages are gone:
```bash
mosquitto_sub -h $MQTT_HOST -p $MQTT_PORT -u $MQTT_USERNAME -P $MQTT_PASSWORD \
  -t "access/+/acl" --retained-only -W 3
```

### 4. Device Rename Procedure (e.g. `keygate1` → `keygate-frontdoor`) (D9)

Renaming a physical door reader must follow strict sequencing to avoid locking the door
or causing an identity split:

1. **Pause monitors**:
   Pause door uptime checks (`keygate1` / `keygate-frontdoor`) on Uptime Kuma.
2. **Pre-populate Devices table BEFORE firmware update**:
   The verifier role gate requires the device to be registered before authorization:
   ```bash
   curl -X POST -H "Authorization: Bearer $ADMIN_BEARER_TOKEN" \
     -H "Content-Type: application/json" \
     -d '{"device_id":"keygate-frontdoor","role":"both","offline_verify":false}' \
     http://localhost:8000/admin/api/devices
   ```
3. **Configure EMQX credentials & ACLs**:
   Provision broker credentials and topic permissions for the new `clientid`:
   ```bash
   cargo run --bin emqx-device -- --device-id keygate-frontdoor --apply
   ```
4. **Build & Deploy Firmware**:
   Build firmware with `DEVICE_ID=keygate-frontdoor`. Use `ota-push.py --prod` to deploy
   to the production reader under probation.
5. **Verify Presence & Taps**:
   Observe hello and presence on `keygate/v2/keygate-frontdoor/hello` and `access/keygate-frontdoor/presence`.
   Perform a physical test tap and verify audit row in `/admin`.
6. **Purge legacy retained state**:
   Execute the Retained-ACL Purge procedure for the old `keygate1` topic tree.
7. **Resume monitors & update configs**:
   Update monitor labels in Uptime Kuma, wiki network tables, and unpause monitors. Keep
   the legacy `keygate1` row in `devices` for historical audit integrity.

### 5. Rollout Drills and Staged Activation Procedures (Tasks 15/16, S4–S6)

These procedures define the operator verification steps for pre-deployment OTA probation,
offline door fallback under degraded network conditions, the 7-day shadow canary soak,
authoritative local-decision activation, and legacy infrastructure retirement.

> **MONITOR PAUSE REMINDER**: Before executing any drill that interrupts network traffic, stops
> the verifier container, pushes firmware images, or cycles power, pause monitors at
> `https://uptime.10bitworks.com/metrics` (using API Key `uk1_pfrCn5jYgx6KryDGOqFWmIcEaKFGDhzZC6XdAZKM`,
> HTTP Basic Auth with empty username).

#### 5.1 OTA Probation Drill (Pre-Deployment Verification)

The ESP32 firmware uses dual-slot OTA with automatic bootloader rollback (`ota_probation.rs`).
Every new OTA image boots in pending probation with a 90-second confirmation deadline
(`PROBATION_DEADLINE_MS = 90_000`) and a 3-attempt crash threshold (`ATTEMPT_THRESHOLD = 3`).
If the image panics, bootloops, or fails to connect to Wi-Fi/broker, the bootloader reverts
to the previous known-good firmware slot without manual intervention.

##### A. Successful Probation Drill (Forward Deployment)

- **Preconditions**:
  - Door reader (`keygate-frontdoor`) is online and publishing heartbeats to `access/keygate-frontdoor/log`.
  - Production image compiled at `/tmp/keygate-app.bin` with target git SHA known.
  - Uptime monitor paused.
- **Commands**:
  ```bash
  # Push firmware image to production reader with explicit production authorization
  python3 scripts/ota-push.py /tmp/keygate-app.bin keygate-frontdoor 10.7.1.106 --prod --wait-secs 90
  ```
- **Observations & Evidence**:
  - `scripts/ota-push.py` output streams chunks (512 bytes each, default 20 ms pace) and publishes `end`.
  - In `access/keygate-frontdoor/log` or EMQX trace (`/var/log/emqx/trace_keygate-frontdoor.log` on `10.7.1.106` — note: the EMQX clientid trace must be re-created for the new identity after executing Section 4 Device Rename):
    - Device logs: `ota: erase complete`, `ota: write complete`, `ota: rebooting into new slot`.
    - Boot banner appears within 90s: `BOOT BANNER: ... fw git:<sha>`.
    - Confirmation marker written to flash: `ota: probation confirmed`.
- **Pass Criteria**:
  - Boot banner displays the target git SHA within 90 seconds.
  - Device self-confirms before deadline: `status` word in otadata marker flips to `0x00000000` (`STATUS_CONFIRMED`).
  - Reader publishes `keygate/v2/keygate-frontdoor/hello` and resumes normal card polling.
- **Fail / Abort Criteria**:
  - Script times out waiting for boot banner (>90s).
  - Bootloop observed (>3 crashes within probation window trigger automatic fallback).
  - Abort action: do not power cycle during chunk streaming; if node does not boot, inspect serial console via physical bench harness.

##### B. Rollback Drill (Proving Automatic Fallback)

- **Preconditions**:
  - Reader running known-good image `SHA_GOOD`.
  - Test build `SHA_BAD` (or staging build) prepared that triggers a probation rejection or fault.
- **Commands**:
  ```bash
  # Push build and explicitly expect rollback to a differing SHA
  python3 scripts/ota-push.py /tmp/keygate-bad.bin keygate-frontdoor 10.7.1.106 \
    --prod --expect-rollback --sha <SHA_BAD_HEX> --wait-secs 120
  ```
- **Observations & Evidence**:
  - Script reports provisional boot: `BOOT BANNER (pushed/provisional build): ... fw git:<SHA_BAD>`.
  - Node fails confirmation (or hits probation deadline past 90s without self-confirm).
  - Node reboots into previous slot: `[drill] ... rollback` or `ROLLBACK CONFIRMED (sha drift observed)`.
  - Script exits code 0 with `ROLLBACK CONFIRMED`.
- **Pass Criteria**:
  - Node automatically reverts to the original slot running `SHA_GOOD`.
  - Door reader continues authenticating cards after fallback without manual reflashing.
- **Fail Criteria**:
  - Node hangs indefinitely in the bad slot or fails to boot either partition (requires USB bench rescue).

#### 5.2 Offline-Fallback Door Drill (Task 15, User Present, Off-Hours)

This drill proves that the door reader successfully consults cached policy and actuates the
lock relay when the verifier or MQTT broker is completely unreachable, buffers tap records
in its write-ahead flash outbox, sounds the correct connectivity warning chirps per the
D11 recovery ladder, and flushes the outbox cleanly upon service restoration.

##### A. Preconditions
- Schedule off-hours maintenance window; operator and user physically present at the front door.
- User has provisioned NTAG 424 DNA fob with valid active membership.
- Door reader has received at least one successful roster sync (`roster_gen > 0`).
- Uptime monitors paused.

##### B. Outage Simulation
Choose ONE of the following methods to simulate a total verifier/broker outage:

**Option 1: Stop Verifier Container (Tests verifier silence with live broker)**
```bash
ssh link-docker "cd /opt/access-control-verifier && docker compose stop verifier"
```

**Option 2: Block MQTT Traffic at Firewall / Network Layer (Tests complete broker unreachability)**
```bash
# On OPNsense firewall (extrawall2, 10.7.1.251) or via temporary iptables on broker host (10.7.1.106):
ssh root@10.7.1.106 "iptables -I INPUT -p tcp --dport 1883 -s 10.7.1.0/24 -j DROP"
```

##### C. Tap Execution & Degraded Behavior Observations
1. **Tap provisioned fob**:
   - Present card to the reader.
   - **Observation**: Door grants access and unlocks relay within ≤600 ms total (500 ms bounded wait for ack + local cache evaluation). Relay pulse holds for 3,000 ms (`RELAY_HOLD_MS = 3000`).
   - LED displays green grant sequence.
2. **Connectivity Alarms (D11 Ladder)**:
   - If broker remains disconnected for > 120 seconds while Wi-Fi is associated, verify the audible alarm:
     - Reader sounds the broker-down chirp (double 900 Hz tone, repeating every 60s, `BROKER_DOWN_ALARM_SECS = 120`).
   - If Wi-Fi is lost for > 60 seconds:
     - Reader sounds the Wi-Fi-down chirp (single 1200 Hz tone, repeating every 60s, `WIFI_DOWN_ALARM_SECS = 60`).
   - *Note*: Chirps are silenced during the initial 5-minute post-boot grace period (`BOOT_GRACE_SECS = 300`).

##### D. Service Restoration & Outbox Drain Verification
1. **Restore service**:
   ```bash
   # If Option 1 was used:
   ssh link-docker "cd /opt/access-control-verifier && docker compose start verifier"

   # If Option 2 was used:
   ssh root@10.7.1.106 "iptables -D INPUT -p tcp --dport 1883 -s 10.7.1.0/24 -j DROP"
   ```
2. **Verify WAL/Outbox Drain in Verifier SQLite Database**:
   The verifier container image does not ship the `sqlite3` binary; inspect the live database
   volume (`access-control-verifier_verifier-data`) using a throwaway Alpine sidecar:
   ```bash
   ssh link-docker "docker run --rm -v access-control-verifier_verifier-data:/data alpine sh -c 'apk add --no-cache sqlite >/dev/null 2>&1 && sqlite3 /data/access.db \"SELECT tap_id, device_id, uid, counter, decision, reason, time_uncertain, dev_ts, recv_ts, kind FROM tap_reports ORDER BY recv_ts DESC LIMIT 5;\"'"
   ```
   **Expected Database Output**:
   - `tap_id` appears in the format `keygate-frontdoor:<seq>`.
   - `decision` is `'granted'`.
   - `time_uncertain` is `1` (if tap occurred before verifier time was synchronized) or `0`.
   - `kind` is `'report'` (flushed outbox decision).
3. **Verify Ring Drain and MQTT Ack Correlation**:
   - Check verifier logs for ack publishing:
     ```bash
     ssh link-docker "docker logs --tail 50 access-control-verifier" | grep "v2 tap/report ingested"
     ```
   - Trigger a non-destructive whole-ring diagnostic dump via MQTT and verify `outbox_depth` returns to 0:
     ```bash
     mosquitto_pub -h 10.7.1.106 -p 1883 -t "keygate/v2/keygate-frontdoor/diag/drain" -m "{}"
     ```
   - Monitor `keygate/v2/keygate-frontdoor/diag` for drained ring lines. Ensure no pending outbox records linger.
4. **Pass Criteria**:
   - Door unlocks during outage from cached policy.
   - Offline tap records appear in `tap_reports` table within ~5 minutes of reconnection (outbox flushes ≤1 unacked record per 100 ms pump pass).
   - Duplicate delivery does not create duplicate entries (idempotent primary key on `tap_id`).
   - Reader chirp stops once MQTT connection is re-established.
5. **Resume Monitors**:
   - Unpause Uptime Kuma monitors.

#### 5.3 Canary Soak Stage Gate (S4)

Before flipping the reader to authoritative local decision mode, it runs in **shadow mode**
for a mandatory observation period. In shadow mode, the device evaluates local decisions,
logs divergences, but actuates the physical relay using the legacy `cmd` path.

- **Duration**: Minimum 7 continuous days (168 hours) in production.
- **Pass Criteria**:
  1. **Zero Unexplained Divergences**: Compare legacy `audit_log` decisions with v2 `tap_reports`
     across the entire soak window using this throwaway sidecar query:
     ```bash
     ssh link-docker "docker run --rm -v access-control-verifier_verifier-data:/data alpine sh -c 'apk add --no-cache sqlite >/dev/null 2>&1 && sqlite3 /data/access.db \"SELECT a.ts AS legacy_ts, r.recv_ts AS v2_ts, a.uid, a.decision AS legacy_decision, r.decision AS v2_decision, a.reason AS legacy_reason, r.reason AS v2_reason FROM audit_log a JOIN tap_reports r ON a.uid = r.uid AND ABS(strftime(\\\"%s\\\", a.ts) - strftime(\\\"%s\\\", r.recv_ts)) < 5 WHERE a.device_id = \\\"keygate-frontdoor\\\" AND a.decision != r.decision;\"'"
     ```
     *Requirement*: Output must return 0 rows. Any divergence requires investigation before S5.
  2. **Zero Anomalies**:
     ```bash
     ssh link-docker "docker run --rm -v access-control-verifier_verifier-data:/data alpine sh -c 'apk add --no-cache sqlite >/dev/null 2>&1 && sqlite3 /data/access.db \"SELECT * FROM anomalies WHERE device_id = \\\"keygate-frontdoor\\\";\"'"
     ```
     *Requirement*: Zero `counter_regression`, `seq_gap`, or `divergence` rows.
  3. **Zero Unexplained Resets**:
     - Check device log topic `access/keygate-frontdoor/log` or EMQX trace.
     - Device uptime must be continuous, interrupted only by planned maintenance or scheduled Wi-Fi AP channel shifts.
  4. **Zero Connectivity Chirps in Steady State**:
     - Audio alarms must remain silent during normal operation.

#### 5.4 Authoritative Flip Procedure (S5)

Once S4 soak criteria pass, activate authoritative local decision mode. The reader will
actuate the door relay directly from its local consult/cache evaluation rather than waiting
for the legacy `access/{id}/cmd` pulse message.

1. **Pause monitors**:
   Pause door monitors in Uptime Kuma.
2. **Execute Authoritative Mode Flip via Verifier Admin API**:
   Set `offline_verify = 1` for `keygate-frontdoor` if not already set:
   ```bash
   curl -X POST -H "Authorization: Bearer $ADMIN_BEARER_TOKEN" \
     -H "Content-Type: application/json" \
     -d '{"device_id":"keygate-frontdoor","role":"both","offline_verify":true}' \
     http://localhost:8000/admin/api/devices
   ```
3. **Trigger Sync & Authoritative Flip Handshake**:
   Send a reboot or hello trigger to initiate the sync cycle. When the reader publishes
   `keygate/v2/keygate-frontdoor/hello`, the verifier verifies roster generation. Upon completing
   roster sync chunks, the verifier dispatches the authoritative flip payload to `keygate/v2/{id}/sync`:
   ```json
   {"authoritative": true}
   ```
   Alternatively, publish the flip payload directly via MQTT:
   ```bash
   mosquitto_pub -h 10.7.1.106 -p 1883 -u $MQTT_USERNAME -P $MQTT_PASSWORD \
     -t "keygate/v2/keygate-frontdoor/sync" -q 1 \
     -m '{"authoritative":true}'
   ```
4. **Post-Flip Verification Taps**:
   - Perform a live physical card tap at the front door.
   - **Latency check**: Observe relay actuation. Decision latency is ≤300 ms (identical or faster than legacy).
   - **Audit verification**: Verify consult still occurs and row lands in `tap_reports`:
     ```bash
     ssh link-docker "docker run --rm -v access-control-verifier_verifier-data:/data alpine sh -c 'apk add --no-cache sqlite >/dev/null 2>&1 && sqlite3 /data/access.db \"SELECT tap_id, uid, decision, reason, recv_ts FROM tap_reports ORDER BY recv_ts DESC LIMIT 1;\"'"
     ```
   - Verify reader log shows authoritative local actuation:
     `blog: local actuation granted uid=<hex>`.
5. **Immediate Rollback Path**:
   If unexpected behavior occurs, flip the reader back to shadow mode immediately without
   reflashing firmware:
   ```bash
   mosquitto_pub -h 10.7.1.106 -p 1883 -u $MQTT_USERNAME -P $MQTT_PASSWORD \
     -t "keygate/v2/keygate-frontdoor/sync" -q 1 \
     -m '{"authoritative":false}'
   ```
6. **Resume monitors**:
   Unpause Uptime Kuma monitors.

#### 5.5 Legacy Retirement Checklist (S6)

After successful authoritative operation (minimum 48 hours post-S5), decommission legacy
v1 endpoints and configuration in the following strict order:

- [ ] **1. Disable Retained ACL Push Loop in Verifier**:
  In verifier configuration, ensure `acl_push_loop` is disabled so the verifier stops broadcasting
  retained per-tag ACL bundles to `access/{id}/acl`.
- [ ] **2. Purge Stale Retained Broker Topics**:
  Execute the Retained-ACL Purge procedure (Section 3 above) to clear retained ACL and presence
  payloads from `access/keygate1/acl`, `access/keygate-frontdoor/acl`, and `access/keygate1/presence`.
  Confirm retained messages are gone:
  ```bash
  mosquitto_sub -h 10.7.1.106 -p 1883 -t "access/+/acl" --retained-only -W 3
  ```
- [ ] **3. Retire EMQX Legacy HTTP Rule**:
  In EMQX broker dashboard (`http://10.7.1.106:18083`) under **Integration → Rules**:
  - Locate legacy rule forwarding `access/+/auth` to verifier `/v1/auth`.
  - Disable and remove the rule once reader firmware no longer publishes to `access/{id}/auth`.
  - *Note*: Verifier v2 communicates directly over rumqttc subscriptions; no HTTP rule is required.
- [ ] **4. Decommission Stale Broker Credentials**:
  Remove legacy device credentials via the EMQX v5 REST API (deletion is not yet implemented in `emqx-device`):
  ```bash
  # Remove legacy device credentials and user authorization rules directly via EMQX REST API
  curl -s -X DELETE -u "$EMQX_API_KEY:$EMQX_API_SECRET" \
    "http://10.7.1.106:18083/api/v5/authentication/password_based%3Abuilt_in_database/users/keygate1"
  curl -s -X DELETE -u "$EMQX_API_KEY:$EMQX_API_SECRET" \
    "http://10.7.1.106:18083/api/v5/authorization/sources/built_in_database/rules/users/keygate1"
  ```
- [ ] **5. Update Uptime Monitor Labels & Wiki Inventory**:
  - Confirm all monitor checks point to `keygate-frontdoor`.
  - Update `network-inventory.md` in wiki with retirement date of legacy v1 protocol.
- [ ] **6. Preserve Historical Database Rows**:
  Do NOT truncate or delete historical rows in `audit_log`, `devices`, or `tags`. Maintain
  `keygate1` entries for compliance and audit trail integrity.

### 6. S2: Enable Broker Authentication and Per-Principal Authorization (Two-Listener Policy)

Stage S2 transitions the keygate EMQX broker (`10.7.1.106`) from open access to an approved two-listener architecture: the broker remains open for anonymous **INSPECTION** (read-only monitoring for members and Ray) while enforcing authentication and per-principal isolation for all operational and sensitive publishing traffic.

**Policy & Architecture**:
- **Port 1883 (`default` TCP listener - Production / Actuation / OTA)**:
  - Authentication: **ON** (built-in database password authenticator).
  - Principals: Seeded credentials for `verifier`, `keygate-frontdoor`, and `keygate-ops`.
  - Authorization: Governed by `built_in_database` per-principal rules. All sensitive publishing (`access/+/cmd`, `access/+/ota/#`, `keygate/v2/+/commission`, `keygate/v2/+/ack`) and all reader/verifier interaction must occur on this port.
  - Anonymous connections on 1883 are rejected.
- **Port 1884 (`inspection` TCP listener - Anonymous Read-Only Observation)**:
  - Authentication: **OFF** (anonymous connections accepted).
  - Scope: Anyone on LAN/VPN can connect with any MQTT client (e.g., MQTT Explorer, `mosquitto_sub`) without credentials to watch messages as they flow.
  - Authorization: Scoped **by listener** via EMQX rule syntax `{listener, <name>}` in the file source (`/api/v5/authorization/sources/file`):
    - **ALLOW** `subscribe` on `access/#` and `keygate/v2/#`.
    - **DENY** `publish` on `#` (strictly read-only; unauthenticated clients cannot inject commands, forge acks, trigger actuation, or push OTA chunks).
  - Identity Note: Claiming a principal username (such as `verifier` or `keygate-ops`) on 1884 gains nothing because unverified identities have no rules or publishing rights on the inspection listener.
  - Privacy/Exposure Ground Truth: The retained per-tag key-table leak is already closed (verifier 0.5.2 + broker retained purge); inspecting `access/#` and `keygate/v2/#` exposes taps, presence, and audit events only, which is explicitly approved.

> **MONITOR PAUSE REMINDER**: Before performing the S2 rollout, pause the uptime monitors
> for the verifier and door reader (`keygate-frontdoor`) at `https://uptime.10bitworks.com/metrics`
> (using API Key `uk1_pfrCn5jYgx6KryDGOqFWmIcEaKFGDhzZC6XdAZKM`, HTTP Basic Auth with empty username).

#### 6.1 Preconditions

1. **Broker Credentials Seeded**:
   Principal credentials and ACL rules are provisioned on EMQX (`10.7.1.106`) and recorded at `/root/keygate-emqx-ops.env` on `10.7.1.106` for:
   - `verifier` service principal
   - `keygate-frontdoor` door reader principal
   - `keygate-ops` operations/admin principal
2. **Door Reader Firmware Embedded Credentials**:
   `keygate-frontdoor` is running v2 firmware (commit `61274f7` or later) with embedded MQTT credentials in the binary, built via the identity build procedure.
3. **Verifier Environment Configuration**:
   The verifier service reads `MQTT_USERNAME` and `MQTT_PASSWORD` from its environment (`src/mqtt.rs:60-65`), which `MqttConfig::to_options` supplies to `rumqttc::MqttOptions::set_credentials` (`src/mqtt.rs:78-80`). Ensure `/opt/access-control-verifier/.env` on `link-docker` (`10.7.1.25`) defines:
   ```bash
   MQTT_USERNAME=verifier
   MQTT_PASSWORD=<verifier_password_from_ops_file>
   ```
4. **EMQX REST API Key**:
   API key `keygate-ops` is provisioned for REST API access.
   > **PORT NOTE**: The EMQX REST API binds port **80** on this deployment (`http://10.7.1.106`), NOT the default `18083`. Basic auth username is the API key value, and password is the API secret.
   ```bash
   export EMQX_BASE="http://10.7.1.106"
   export EMQX_API_KEY="<api_key_value>"
   export EMQX_API_SECRET="<api_secret_value>"
   ```

#### 6.2 Pause Uptime Monitors

Pause the checks in Uptime Kuma to avoid false alarms during reconnects:
- `keygate-frontdoor` (door reader presence)
- `access-control-verifier` (`/healthz` endpoint)

#### 6.3 The Flip: Two-Listener Configuration Procedure

Execute the following steps sequentially on `10.7.1.106` (or via SSH as root):

1. **Verify Authenticator State & Authorization Chain via REST (GET-first check)**:
   Inspect the current status of the built-in database authenticator:
   ```bash
   curl -s -u "$EMQX_API_KEY:$EMQX_API_SECRET" \
     "${EMQX_BASE}/api/v5/authentication/password_based%3Abuilt_in_database" | jq .
   ```
   Confirm `enable` is currently `false` (dormant).

   Re-confirm the authorization source ordering and default action:
   ```bash
   curl -s -u "$EMQX_API_KEY:$EMQX_API_SECRET" \
     "${EMQX_BASE}/api/v5/authorization/sources" | jq .
   curl -s -u "$EMQX_API_KEY:$EMQX_API_SECRET" \
     "${EMQX_BASE}/api/v5/authorization/settings" | jq .
   ```
   > **Confirmed Broker Topology (EMQX 6.2.0)**:
   > - Sources chain: `built_in_database` FIRST (`type: "built_in_database"`), `file` SECOND (`type: "file"`). Per-principal rules are consulted before the file source.
   > - Global settings: `no_match: "deny"`, `deny_action: "ignore"`.
   >
   > Because `built_in_database` is evaluated first and global fallback is `deny`, listener-scoped rules in the file source govern anonymous access on 1884 while authenticated principals on 1883 hit their DB rules first.

2. **Create the Inspection Listener on Port 1884 (REST API)**:
   > **Verified Listener Recon (2026-11-02)**: `GET /api/v5/listeners` run against the live broker returns four listeners: `tcp:default` (bind `0.0.0.0:1883`, running, 3 conns), `ssl:default` (`0.0.0.0:8883`), `ws:default` (`0.0.0.0:8083`), and `wss:default` (`0.0.0.0:8084`). A TCP listener's schema fields are `id, name, type, bind, number, enable` (+ nested `status` in GET responses). The creation payload for the inspection listener is therefore: `{"type":"tcp","name":"inspection","bind":"0.0.0.0:1884","enable":true}`. *Residual note*: Confirm at execution time whether `POST` or `PUT` on `/api/v5/listeners` vs `/api/v5/listeners/tcp:inspection` accepts creation (read-only recon could not test writes).
   >
   > *Listener authn scope*: The existing ssl/ws/wss listeners are covered by the global authentication flip (authn is broker-wide, not per-listener), while the inspection listener opts OUT via its per-listener `enable_authn: false` setting (EMQX per-listener override) — confirm `enable_authn` as the exact key in the listener schema docs at execution.
   
   First inspect existing listeners:
   ```bash
   curl -s -u "$EMQX_API_KEY:$EMQX_API_SECRET" \
     "${EMQX_BASE}/api/v5/listeners" | jq .
   ```
   
   Create the listener `tcp:inspection` bound to port 1884:
   ```bash
   cat << 'EOF' > /tmp/s2_listener_inspection.json
   {
     "type": "tcp",
     "name": "inspection",
     "bind": "0.0.0.0:1884",
     "enable": true
   }
   EOF

   # POST or PUT depending on schema discovered via GET
   curl -s -X POST -u "$EMQX_API_KEY:$EMQX_API_SECRET" \
     -H "Content-Type: application/json" \
     -d @/tmp/s2_listener_inspection.json \
     "${EMQX_BASE}/api/v5/listeners" | jq .
   ```
   
   *Fallback (CLI / Configuration file)*: If REST listener creation fails schema validation, configure the listener in `/etc/emqx/emqx.conf` (e.g., `listeners.tcp.inspection { bind = "0.0.0.0:1884" }`) and run `emqx ctl conf reload --replace`.

3. **Backup `/etc/emqx/acl.conf` for Rollback Reference**:
   Keep a local disk backup of the pre-S2 configuration:
   ```bash
   cp -p /etc/emqx/acl.conf /etc/emqx/acl.conf.bak-pre-s2
   ```
   *Note*: On EMQX 6.2, editing `/etc/emqx/acl.conf` on disk alone was NOT observed to hot-reload authorization rules into runtime memory. The REST API manages the file authorization source authoritatively.

4. **Update File Authorization Rules with Listener-Scoped Rules via REST (Verified Mechanism)**:
   Update the file source rules to:
   - Deny `$SYS/#` subscribe and publish globally.
   - For `{listener, "tcp:inspection"}` (or `{listener, inspection}`):
     - **ALLOW** `subscribe` on `access/#` and `keygate/v2/#`.
     - **DENY** `publish` on `#`.
     - **DENY** all other actions.
   - Replace global `{allow, all}` with `{deny, all}`.

   > **BENCH-VERIFY FIRST NOTE**: Confirm whether EMQX 6.2 listener condition syntax in the file source expects `{listener, "tcp:inspection"}` or `{listener, inspection}` or `{listener, 'tcp:inspection'}`. Read back via GET after PUT to ensure the parser accepted the rule without errors.

   ```bash
   cat << 'EOF' > /tmp/s2_file_rules.json
   {
     "enable": true,
     "rules": "{deny, all, subscribe, [\"$SYS/#\"]}.\n{deny, all, publish, [\"$SYS/#\"]}.\n%% Inspection listener rules: read-only access to tap and event feeds\n{allow, {listener, \"tcp:inspection\"}, subscribe, [\"access/#\", \"keygate/v2/#\"]}.\n{deny, {listener, \"tcp:inspection\"}, publish, [\"#\"]}.\n{deny, {listener, \"tcp:inspection\"}}.\n%% S2 flip: default allow disabled; built_in_database rules govern 1883 authenticated principals\n{deny, all}."
   }
   EOF

   curl -s -X PUT -u "$EMQX_API_KEY:$EMQX_API_SECRET" \
     -H "Content-Type: application/json" \
     -d @/tmp/s2_file_rules.json \
     "${EMQX_BASE}/api/v5/authorization/sources/file" | jq .

   # Read-back verification to confirm rules parsed cleanly and are live
   curl -s -u "$EMQX_API_KEY:$EMQX_API_SECRET" \
     "${EMQX_BASE}/api/v5/authorization/sources/file" | jq -r .rules
   ```

5. **Enable Built-in Database Authentication on Port 1883**:
   Enable the password-based authenticator:
   ```bash
   curl -s -X PUT -u "$EMQX_API_KEY:$EMQX_API_SECRET" \
     -H "Content-Type: application/json" \
     -d '{"enable": true}' \
     "${EMQX_BASE}/api/v5/authentication/password_based%3Abuilt_in_database" | jq .
   ```
   > **Note**: If the PUT requires the full configuration object on your EMQX build, merge the GET response with `"enable": true`.

#### 6.4 Verification Ladder

Verify each rung of the ladder before declaring the flip successful:

##### Rung A: Inspection Listener (:1884) Allows Anonymous Subscribe, Denies Publish
1. **Anonymous subscribe succeeds on 1884**:
   ```bash
   # Must connect anonymously and receive events
   mosquitto_sub -h 10.7.1.106 -p 1884 -t "access/+/log" -W 5
   mosquitto_sub -h 10.7.1.106 -p 1884 -t "keygate/v2/+/hello" -W 5
   # Expected output: Connects cleanly without credentials; receives messages if active.
   ```
2. **Anonymous publish is rejected on 1884**:
   ```bash
   # Attempting to publish must be rejected or dropped by broker ACL
   mosquitto_pub -h 10.7.1.106 -p 1884 -t "access/keygate-frontdoor/cmd" -m '{"pulse":3000}' -q 1
   # Expected output: Publish fails / connection drops / error rc 128 (Not authorized)
   ```
3. **Spoofed principal gains nothing on 1884**:
   ```bash
   # Connecting with username "verifier" without auth on 1884 still cannot publish
   mosquitto_pub -h 10.7.1.106 -p 1884 -u "verifier" -t "access/keygate-frontdoor/cmd" -m '{"pulse":3000}' -q 1
   # Expected output: Denied (no publish permission on inspection listener)
   ```

##### Rung B: Production Listener (:1883) Rejects Anonymous & Invalid Probes
1. **Anonymous connection rejected on 1883**:
   ```bash
   # Must fail with NOT_AUTHORIZED (rc = 5 or connect error)
   mosquitto_sub -h 10.7.1.106 -p 1883 -t "access/+/log" -W 5
   # Expected output: Connection error / Not authorized (CONNACK rc 4 or 5)
   ```
2. **Connection with invalid credentials rejected on 1883**:
   ```bash
   mosquitto_sub -h 10.7.1.106 -p 1883 -u "fakeuser" -P "fakepass" -t "access/+/log" -W 5
   # Expected output: Connection refused: Not authorized
   ```
3. **Valid ops connection succeeds on 1883**:
   ```bash
   mosquitto_sub -h 10.7.1.106 -p 1883 -u "keygate-ops" -P "<ops_password>" -t "keygate/v2/+/hello" -W 5
   # Expected output: Successfully subscribes without error
   ```

##### Rung C: Door Reconnects and Hellos Resume on 1883
Within ~60 seconds (door retry cadence), the door reader associates on 1883 with embedded credentials:
```bash
mosquitto_sub -h 10.7.1.106 -p 1883 -u "keygate-ops" -P "<ops_password>" -t "keygate/v2/keygate-frontdoor/hello" -C 1
```
**Expected output**: Hello JSON containing `git_sha`, `roster_gen`, and `key_versions: [1]`.

##### Rung D: Verifier Reconnects & Ingests Events on 1883
Check verifier container status and logs on `10.7.1.25`:
```bash
ssh link-docker "cd /opt/access-control-verifier && docker compose restart verifier"
ssh link-docker "docker logs --tail 50 -f access-control-verifier"
```
**Expected output**:
- Log indicates successful MQTT connection to `10.7.1.106:1883`.
- Ingestion of door presence: `presence online reader=keygate-frontdoor`.
- Ingestion of hello: `v2 hello processed device=keygate-frontdoor`.

##### Rung E: Supervised Physical Tap & Inspection Verification
1. Perform one live physical tap with a provisioned member fob at the front door.
2. In a separate terminal, watch on the anonymous inspection listener:
   ```bash
   mosquitto_sub -h 10.7.1.106 -p 1884 -t "keygate/v2/+/tap" -v
   ```
3. **Expected output**:
   - Relay energizes (≤300 ms grant latency).
   - Tap message appears on the anonymous inspection subscriber on 1884.
   - Verifier logs report `v2 tap/report ingested`.
   - Admin UI (`/admin`) Tap Reports feed displays a new `granted` tap record.

#### 6.5 Rollback Procedure

If any verification step fails, execute immediate rollback:

1. **Restore File ACL Catch-All via REST**:
   Restore the file source rules via REST PUT (or restore `/etc/emqx/acl.conf.bak-pre-s2` and run `emqx ctl conf reload --replace`):
   ```bash
   cat << 'EOF' > /tmp/s2_file_rules_rollback.json
   {
     "enable": true,
     "rules": "{deny, all, subscribe, [\"$SYS/#\"]}.\n{deny, all, publish, [\"$SYS/#\"]}.\n{allow, all}."
   }
   EOF

   curl -s -X PUT -u "$EMQX_API_KEY:$EMQX_API_SECRET" \
     -H "Content-Type: application/json" \
     -d @/tmp/s2_file_rules_rollback.json \
     "${EMQX_BASE}/api/v5/authorization/sources/file" | jq .

   # Restore backup file on disk
   cp /etc/emqx/acl.conf.bak-pre-s2 /etc/emqx/acl.conf
   ```

2. **Disable Built-in Database Authentication**:
   ```bash
   curl -s -X PUT -u "$EMQX_API_KEY:$EMQX_API_SECRET" \
     -H "Content-Type: application/json" \
     -d '{"enable": false}' \
     "${EMQX_BASE}/api/v5/authentication/password_based%3Abuilt_in_database" | jq .
   ```

3. **Delete or Disable Port 1884 Inspection Listener**:
   Remove or disable the inspection listener via REST:
   ```bash
   curl -s -X DELETE -u "$EMQX_API_KEY:$EMQX_API_SECRET" \
     "${EMQX_BASE}/api/v5/listeners/tcp:inspection" | jq .
   ```
   *(If configured via `emqx.conf`, comment out the `listeners.tcp.inspection` block and run `emqx ctl conf reload --replace`)*.

4. **Verify Reconnect**:
   Verify anonymous `mosquitto_sub` succeeds again on 1883 and readers reconnect. Restart the verifier container if needed (`docker compose restart verifier`).

#### 6.6 Post-S2 Operations

All administrative tools and operational scripts connecting over MQTT now target port 1883 with credentials:
- **OTA Pushes**: Future firmware pushes via `ota-push.py` target port 1883 with ops credentials:
  ```bash
  python3 scripts/ota-push.py <image.bin> keygate-frontdoor 10.7.1.106 --prod \
    --user keygate-ops --pass <password_from_ops_file>
  ```
  Or export environment variables:
  ```bash
  export MQTT_USERNAME=keygate-ops
  export MQTT_PASSWORD=<password_from_ops_file>
  python3 scripts/ota-push.py <image.bin> keygate-frontdoor 10.7.1.106 --prod
  ```
- **Member / Demo Monitoring**: Members and Ray can point MQTT Explorer or tools directly to `10.7.1.106:1884` (no credentials needed) to view door activity and telemetry in real time.
- **Unpause Monitors**: Unpause Uptime Kuma monitors once verification completes.


