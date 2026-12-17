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
      | Publish        | `bell`                   | all            |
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
# member_key is the member's Authentik pk (admin UI → Members → "Authentik ID")
curl -H "Authorization: Bearer $ADMIN_BEARER_TOKEN" \
     -H 'Content-Type: application/json' \
     -d '{"member_key":"<authentik pk>","device_id":"keygate1","ttl_secs":120}' \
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

### Doorbell card (`BELL`) — reader firmware ≥ 3c59215

> **Status 2026-12-15 03:3x CST:** rolled out and working on the front door.
> Reader `keygate-frontdoor` on `49220d8` (later: pattern-card build) rings
> from a real NFC Tools BELL card — `bell keyword found in sector 1` then
> `bell: rang (+53 ms since tap)`. Owner supplied the house rhythm:
> `200,100,100,100,100,100,200,100,100,400,200,100,200`. The scan bug that
> blocked the first taps (sector 1 never tried with the NDEF key, card not
> re-activated after a failed auth) is fixed in `49220d8`; the reader was
> moved to the authenticated broker port 1884 in `48988cf`.
> Observed during the ring test: `esp_bell` came back on a new TCP session
> right after the ring, i.e. it likely resets while driving its relay. If it
> only plays the first ding, that is a BELL hardware/firmware issue, not the
> reader's.

There is no doorbell button outside. A plain card holding the text `BELL`
(or a ring pattern of its own) rings the shop doorbell when tapped on the
front-door reader. The reader publishes to `bell` itself (QoS 1); the bell
(`10BitWorks/BELL`, client `esp_bell`, subscribes `bell` QoS 0) plays the
CSV of milliseconds as ring, pause, ring, pause … The verifier is not
involved and the relay is never touched.

- **Make a card:** any default-key MIFARE Classic 1K/4K (or
  Ultralight/NTAG21x). Write as an NDEF text record (NFC Tools / NXP
  TagWriter) or plain text into a data block (MIFARE Classic Tool):
  - `BELL` (any case) → house pattern
    `200,100,100,100,100,100,200,100,100,400,200,100,200`;
  - a pattern of your own: comma-separated ms, e.g. `400,200,100,150`.
    1..=32 tokens, each 1..=5000 ms, total ≤ 20000 ms; even index rings,
    odd pauses. Anything else (`DOORBELL`, `BEEP`, `0`, `200,,100`) does
    not ring.
- **Broker ACL:** the reader principal needs `publish` on `bell`. Existing
  readers do **not** have it (the 22-rule set); add it before or with the
  firmware. Built-in-database rules are replaced wholesale, so back the
  current set up and PUT the whole array plus the new rule (envelope:
  `{"username": "<id>", "rules": [...]}`; each rule is
  `{"permission":"allow","action":"publish","topic":"bell","qos":[0,1,2],"retain":"all"}`):
  ```bash
  # on 10.7.1.106; key:secret = EMQX_API_KEY:EMQX_API_SECRET from /root/keygate-emqx-ops.env
  U=http://127.0.0.1/api/v5/authorization/sources/built_in_database/rules/users/keygate-frontdoor
  curl -s -u "$EMQX_API_KEY:$EMQX_API_SECRET" "$U" -o /root/acl-keygate-frontdoor-before-bell.json
  # …append the bell rule to .rules in that file, then:
  curl -s -X PUT -u "$EMQX_API_KEY:$EMQX_API_SECRET" -H 'Content-Type: application/json' -d @/root/acl-new.json "$U"
  ```
  The authz cache is 1 minute — wait that long before testing. With
  `deny_action: ignore` a missing rule is a **silent** drop (the device log
  still says `bell: rang`), so if the bell is quiet, check the ACL first.
- **Onboard new readers** with `emqx-device`: the `bell` publish rule is
  part of every role's template since this change.
- **Test without a card:** publish the payload as any client allowed on
  `bell` (e.g. the `guest` principal) and listen for the bell:
  ```bash
  mosquitto_pub -h 10.7.1.106 -p 1883 -t bell -m '200,100,100,100,100,100,200,100,100,400,200,100,200' -q 1
  ```
- **Device log:** `bell card uid=<hex> — ringing (...)`, then
  `bell: rang (+N ms since tap)`. A card that says BELL also writes the
  usual non-DNA tap record. One ring per 5 s per reader; a request older
  than 3 s is dropped (`bell: ring request N ms old — dropped`).
- **Card specifics:** MIFARE Classic is read with the default keys
  (transport, NDEF, MAD; A then B), all sectors, ≤ 1.5 s. 7-byte-UID
  Classic cards authenticate with the **last four** UID bytes (NXP AN10927
  §3.2.5) — the firmware fixed this in the same change.

## Self-service portal

The access verifier includes a self-service NFC key portal (`/me`) with Authentik OIDC authentication.

### Environment variables

- `AUTHENTIK_ISSUER`: OIDC per-app Issuer URL, e.g. `https://auth.10bitworks.org/application/o/keygate-portal/` (not the domain root — domain-level discovery 404s). Since 0.3.1 the ID-token `iss` check accepts the issuer with or without a trailing slash (`from_env` trims for URL construction; Authentik's token `iss` carries the slash). Do **not** reuse `AUTHENTIK_URL` (which is the Authentik REST API base for member sync).
- `AUTHENTIK_CLIENT_ID`: Confidential OAuth2/OIDC Client ID.
- `AUTHENTIK_CLIENT_SECRET`: Confidential OAuth2/OIDC Client Secret.
- `PUBLIC_URL`: Publicly accessible base URL for the portal (e.g. `https://keys.10bitworks.org`). Redirect URI registered in Authentik must be `{PUBLIC_URL}/auth/callback`. Cookie `Secure` attribute is set when `PUBLIC_URL` begins with `https://`.
- `SESSION_SECRET`: Secret key for HMAC-SHA256 signing of the `keygate_session` JWT cookie.
- `SESSION_LIFETIME_HOURS`: Member session window in hours (defaults to `720` = 30 days). **Sliding**: any authenticated request past half the window re-issues the cookie, so a member who visits regularly is never signed out while an idle one still expires. Before 0.6.0 this was a flat 12 hours, which is why returning members kept hitting a sign-in card although Authentik still had a session.
- `ADMIN_SESSION_LIFETIME_HOURS` (0.6.0+): window for sessions that carry `ADMIN_ROLE` (defaults to `12`), same sliding rule. Keeps a revoked admin role from mattering for weeks. Role changes (grant *or* revoke) only land on the next sign-in — sign out and back in to pick one up.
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
   - **Sub mode: "Based on user ID"** (`sub_mode = user_id`, 0.6.0+). The ID
     token `sub` must be the user's numeric `pk`; that is the member identity
     every roster row, tag, job and audit entry is keyed by. Set it on the
     provider (Authentik → Applications → Providers → KeyGate Portal →
     *Sub mode*), or `PATCH /api/v3/providers/oauth2/<pk>/ {"sub_mode":"user_id"}`.
     Until it is set, the callback resolves `preferred_username` → `pk`
     through the REST API (`AUTHENTIK_TOKEN`) so sign-in keeps working; if
     that lookup is impossible the callback answers 400 with the fix in the
     message. Never set it back to "Based on the username": usernames change.
   - `preferred_username` claim in ID token — display only, never a key.
   - `roles` (or `groups`) array claim in ID token. The `KeyGate Roles` scope
     mapping must use `request.user.all_roles()` (direct + group-inherited
     roles). `request.user.ak_roles` does not exist in authentik 2026.x — a
     mapping referencing it throws `AttributeError`, authentik silently omits
     the claim, and every user loses admin (check Events →
     `property_mapping_exception`).
5. **Admin Access**:
   - Users with `ADMIN_ROLE` (default `Onboarder`) in their `roles` or `groups` array can access `/admin` and `/admin/api/*` directly via browser session without needing a separate `ADMIN_BEARER_TOKEN`.
   - Logged-in non-admin sessions hitting `/admin` receive a 403 Forbidden page rather than an authentication loop.
   - Signed-out requests to `/admin` (non-API paths) redirect to
     `/auth/login?next=/admin` (0.6.0+; earlier releases sent them to `/`),
     so an admin with a live Authentik session lands straight back on
     `/admin`. `/admin/api/*` keeps its JSON 401.

### User Flow & Provisioning Policy

- **Self-service URL**: `GET /` redirects to `GET /me`.
- **Automatic sign-in (0.6.0+)**: `GET /me` without a valid session
  redirects to `GET /auth/login`, which starts the Authentik flow. With a
  live Authentik session the whole thing is one transparent bounce back to
  `/me` — there is no "Sign in for Key Card Access" card any more. `/me` is
  only ever rendered for a valid session (`Cache-Control: no-store`). The
  button, where one exists (Unrecognized Key page, signed-out page), reads
  **"Sign in"**.
- **Sign-in loop guard**: `/auth/login` counts consecutive starts in the
  `keygate_oidc_attempts` cookie (60 s window). A browser that drops the flow
  or session cookie would otherwise loop `/me` → Authentik →
  `/auth/callback` → `/auth/login` forever; after 3 bounces it gets a
  "Sign-in is not completing" page instead (check that cookies are allowed
  for the portal host and that the clock is sane). A successful callback
  clears the counter.
- **Post-login destination**: `/auth/login?next=<same-origin path>` is
  honoured by the callback (used by `/admin`). Only paths starting with `/`
  are accepted — no `//host`, no backslashes, nothing under `/auth/`;
  everything else falls back to `/me`.
- **Logout** (`POST /auth/logout`) clears the session cookie and redirects
  to `/auth/signed-out`, a static page with a **Sign in** button. It
  deliberately does not land on `/me`, which would start the Authentik flow
  and sign the user straight back in. Logging out of Authentik itself is
  separate (Authentik → user menu → Sign out).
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
  Blueprint restyle, roster sync on first login, phone sync). 0.6.0 adds
  pk-keyed member identity (automatic migration), automatic sign-in and
  sliding 30-day sessions — see "Member identity" below before upgrading.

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

### Member identity: Authentik `pk` (0.6.0+)

Members used to be linked by Authentik **username**; usernames change, and a
rename silently orphaned the member's tag (the roster gained a new row, the
tag kept pointing at the old key and read as `expired_membership`). Every
`member_key` — `members`, `tags`, `jobs`, `overrides`, `audit_log` — is now
the Authentik user **`pk`** (decimal string). `members.username` is kept for
display and is never a key. The admin UI resolves pk → "Display Name
(username)" client-side; the self-service portal shows the username.

**Upgrade procedure (one-time, automatic):**

1. **Back up the database** (see Backup and Restore) — the migration rewrites
   rows in place.
2. **Set the provider's Sub mode** to "Based on user ID" (see Scopes &
   Claims). Sign-in works without it via the REST fallback, but set it anyway.
3. Deploy the 0.6.0+ image (`docker compose pull && docker compose up -d`).
   On startup the verifier detects the legacy scheme
   (`config.member_key_scheme = username`, derived from username-less
   roster rows), lists **every** Authentik user (`/api/v3/core/users/`, no
   group filter — ex-members' tags must remap too) and rewrites all five
   tables plus the marker in **one transaction**. The log line is
   `member_key migration to pk complete: … remapped members=… tags=…`.
   Rows for users Authentik has deleted stay username-keyed (`unmapped`)
   and read as ex-members; the next sync cycle drops their roster row.
4. **Fail-closed**: if Authentik is unreachable the verifier logs
   `member_key migration to pk failed` and exits(1) so the container
   restarts and retries — it never serves a half-remapped database. The
   roster sync likewise refuses to write pk-keyed rows while the marker
   says `username`.
5. Verify: `SELECT value FROM config WHERE key='member_key_scheme'` → `pk`,
   and `SELECT member_key, username FROM members LIMIT 5` shows numeric keys.
   Existing browser sessions (username-keyed JWTs) are rejected once and
   their owners re-signed-in automatically.

**Operator-facing APIs** (`POST /admin/api/tags/enroll`, `POST
/admin/api/jobs`, `POST /v1/jobs`, `POST /admin/api/overrides`) take
`member_key` = the pk. Look it up in the admin UI's Members table
("Authentik ID" column) or `GET /admin/api/members`.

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

### 6. S2: Enable Broker Authentication and Per-Principal Authorization (Single-Listener Guest Policy)

Stage S2 transitions the keygate EMQX broker (`10.7.1.106`) from open access to an authenticated single-listener architecture on port 1883, backed by a public `guest` principal for transparent inspection and ringing the bell.

> **SECURITY — state check 2026-12-14 (read-only audit; the S2 state described below is NOT what is running):**
>
> - **Authentication is OFF.** `password_based:built_in_database` has `enable: false`. EMQX audit log: switched off **2026-11-24 21:55 CST** via API key `temp_hermes_setup`, at the same time as the file-ACL deny list ("members may subscribe, not publish", source of truth for that decision: the comment block in the file source rules).
> - **Per-principal ACLs are therefore self-asserted.** Authorization matches on the `username` field of CONNECT, which nobody verifies. Verified from the members VLAN with a stdlib MQTT 3.1.1 probe (subscribe only, no publishes):
>
>   | Client | `CONNECT` | `SUBSCRIBE writer/keygate-frontdoor/job` |
>   | :--- | :--- | :--- |
>   | anonymous | accepted | refused (file deny) |
>   | claims `nobody` | accepted | refused (no DB rules → file deny) |
>   | claims `keygate-frontdoor`, **no password** | accepted | **granted** |
>
>   The same rule set governs publish, so by the same mechanism a client that claims `verifier` can publish `access/<id>/cmd` (door open), `keygate/v2/<id>/sync` (roster injection) and `keygate/v2/<id>/commission`; one that claims `keygate-ops` can publish `access/<id>/ota/{meta,data,end}` (reader firmware replacement). **Anyone who can reach `10.7.1.106:1883` — which the member Wi-Fi can, by design — has door-opening and reader-reflash capability.** The file deny list does not help against a claimed username (database rules are consulted first).
> - Anonymous clients can additionally publish anything not in the file deny list, including all of `keygate/v2/#` (the deny list covers `access/+/{auth,cmd,acl,presence,log,ota/#}` and `writer/+/*` only). `esp_bell` relies on this anonymous access.
> - Probing note: EMQX's default file rule `{allow, {ipaddr, "127.0.0.1"}, all, [...]}` allows a client on the broker host everything — never test ACLs from loopback.
> - **Why it is off (EMQX log):** `esp_bell` (no credentials in its firmware) was rejected every minute (`authentication_failure … bad_username_or_password`) from 2026-11-24 21:51; authn was switched off at 21:55:27, four seconds after the last failure.
> - **Owner policy (2026-12-15) — this supersedes the S2 "Authentication: ON" goal below:** the broker is **open by default**. Any client, with any or no username and no password, may publish/subscribe any topic (ring `bell`, watch `access/#` and `keygate/v2/#`). Only **keygate control topics opt in to auth**: publishing to them, and a few subscriptions that carry secrets, require a *verified* principal. Makers must never need an account. Everyone on the LAN is treated as relatively trusted; the gate exists to keep keygate control from being accident-prone, not to defend against a determined insider.
> - **Applied 2026-12-15 (see 6.7):** the open-by-default / keygate-opt-in design below is live on the broker: authenticator ON, `tcp:keygate` (:1884) authenticated for verifier/reader/ops, maker listeners (1883/8883/8083/8084) open with `enable_authn: false`, file ACL moved in front and ending in a listener-scoped allow. Verified from the members VLAN: anonymous can ring `bell` and watch `access/#`/`keygate/v2/#`, cannot publish `keygate/v2/#` or subscribe `commission`/`writer` job/`ota/data`; a claimed username on 1883 buys nothing; 1884 refuses anonymous/wrong passwords and honours the real principal passwords.

**Policy & Architecture**:
- **Single Listener (:1883)**:
  - Authentication: **ON** (built-in database password authenticator).
  - Principals:
    - `verifier`: Service principal for central tap consults, roster sync, and commissioning.
    - `keygate-frontdoor`: Door reader principal with embedded binary credentials.
    - `keygate-ops`: Administrative/operations principal for OTA deployments and diagnostics.
    - **`guest`**: Publicly known principal (SEEDED 2026-11-02, dormant; credentials recorded in `/root/keygate-emqx-ops.env` on `10.7.1.106`, intended for publication in the member wiki).
  - Authorization: Governed strictly by `built_in_database` per-principal rules. Anonymous connections on port 1883 are rejected.
- **Guest Role as the Anonymous Lane**:
  - Seeded ACL rules for `guest`:
    - `publish bell`: Anyone on LAN/VPN can ring the doorbell (physically equivalent to walking up and pressing a physical button in the building).
    - `subscribe access/#`: Transparent observation of door presence and tap logs.
    - `subscribe keygate/v2/#`: Inspection of v2 device telemetry and hellos.
    - *Deny everything else*: Guest cannot publish to `access/+/cmd`, `access/+/ota/#`, `keygate/v2/+/commission`, or `keygate/v2/+/ack`.
  - Privacy/Exposure Ground Truth: Retained per-tag key-table broadcasting was permanently retired in verifier 0.5.2 and broker retained topics were purged. Inspecting `access/#` and `keygate/v2/#` exposes taps, presence, and audit events only—fully aligned with the owner's policy that the broker remains open for inspection and demonstration.
- **Pre-Flip Dependency: Bell Device (`esp_bell`)**:
  - The physical bell client `esp_bell` currently runs on the broker as an anonymous subscriber (rings on messages published to `bell`).
  - When authn turns ON, `esp_bell` will disconnect unless provisioned with credentials before or during the flip.
  - **OPEN OWNER DECISION**:
    - *Option A*: Bake the public `guest` credentials into `esp_bell` firmware/config.
    - *Option B*: Provision a dedicated principal (e.g. `bell`) with subscribe permissions on `bell`.

> **MONITOR PAUSE REMINDER**: Before performing the S2 rollout, pause the uptime monitors
> for the verifier and door reader (`keygate-frontdoor`) at `https://uptime.10bitworks.com/metrics`
> (using API Key `uk1_pfrCn5jYgx6KryDGOqFWmIcEaKFGDhzZC6XdAZKM`, HTTP Basic Auth with empty username).

#### 6.1 Preconditions

1. **Broker Principals Seeded**:
   Principal credentials and ACL rules are provisioned on EMQX (`10.7.1.106`) and recorded at `/root/keygate-emqx-ops.env` on `10.7.1.106` for:
   - `verifier` service principal
   - `keygate-frontdoor` door reader principal
   - `keygate-ops` operations/admin principal
   - `guest` public inspection and doorbell principal
2. **Door Reader Firmware Embedded Credentials**:
   `keygate-frontdoor` is running v2 firmware (commit `61274f7` or later) with embedded MQTT credentials in the binary, built via the identity build procedure.
3. **Verifier Environment Configuration**:
   The verifier service reads `MQTT_USERNAME` and `MQTT_PASSWORD` from its environment (`src/mqtt.rs:60-65`), which `MqttConfig::to_options` supplies to `rumqttc::MqttOptions::set_credentials` (`src/mqtt.rs:78-80`). Ensure `/opt/access-control-verifier/.env` on `link-docker` (`10.7.1.25`) defines:
   ```bash
   MQTT_USERNAME=verifier
   MQTT_PASSWORD=<verifier_password_from_ops_file>
   ```
4. **Owner Decision on Bell Device (`esp_bell`)**:
   Owner has confirmed the credential path for `esp_bell` (Option A: guest credentials; Option B: dedicated principal) so the bell does not stay disconnected post-flip.
5. **EMQX REST API Key**:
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

#### 6.3 The Flip: Single-Listener Procedure

Execute the following steps sequentially on `10.7.1.106` (or via SSH as root):

1. **Verify Authenticator State & Authorization Chain via REST (GET-first check)**:
   Inspect the current status of the built-in database authenticator:
   ```bash
   curl -s -u "$EMQX_API_KEY:$EMQX_API_SECRET" \
     "${EMQX_BASE}/api/v5/authentication/password_based%3Abuilt_in_database" | jq .
   ```
   Confirm `enable` is currently `false` (dormant).

   Re-confirm authorization sources ordering and default action:
   ```bash
   curl -s -u "$EMQX_API_KEY:$EMQX_API_SECRET" \
     "${EMQX_BASE}/api/v5/authorization/sources" | jq .
   curl -s -u "$EMQX_API_KEY:$EMQX_API_SECRET" \
     "${EMQX_BASE}/api/v5/authorization/settings" | jq .
   ```
   > **Confirmed Broker Topology (EMQX 6.2.0)**:
   > - Sources chain: `built_in_database` FIRST (`type: "built_in_database"`), `file` SECOND (`type: "file"`). Per-principal rules are evaluated before the file source.
   > - Global settings: `no_match: "deny"`, `deny_action: "ignore"`.
   >
   > Because `built_in_database` is evaluated first and global fallback is `deny`, replacing `{allow, all}` with `{deny, all}` in the file source ensures that only explicitly permitted DB principal rules are allowed.

2. **Backup `/etc/emqx/acl.conf` for Rollback Reference**:
   Keep a local disk backup of the pre-S2 configuration:
   ```bash
   cp -p /etc/emqx/acl.conf /etc/emqx/acl.conf.bak-pre-s2
   ```
   *Note*: On EMQX 6.2, editing `/etc/emqx/acl.conf` on disk alone was NOT observed to hot-reload authorization rules into runtime memory. The REST API manages the file authorization source authoritatively.

3. **Update File Authorization Rules via REST (Swap `{allow, all}` with `{deny, all}`)**:
   Update the file source rules so unauthenticated fall-through or unauthorized topics are denied.
   > **Confirmed Shape (EMQX 6.2.0 REST API)**: The PUT body **MUST retain `"type": "file"`**; stripping `type` fails with `400 missing_type_field`. Returns `204 No Content`. Verify via read-back of the last active rule.
   ```bash
   cat << 'EOF' > /tmp/s2_file_rules.json
   {
     "type": "file",
     "enable": true,
     "rules": "{deny, all, subscribe, [\"$SYS/#\"]}.\n{deny, all, publish, [\"$SYS/#\"]}.\n%% S2 flip: default allow disabled; built_in_database rules govern authenticated principals\n{deny, all}."
   }
   EOF

   curl -s -i -X PUT -u "$EMQX_API_KEY:$EMQX_API_SECRET" \
     -H "Content-Type: application/json" \
     -d @/tmp/s2_file_rules.json \
     "${EMQX_BASE}/api/v5/authorization/sources/file"

   # Read-back verification to confirm rules parsed cleanly and are live
   curl -s -u "$EMQX_API_KEY:$EMQX_API_SECRET" \
     "${EMQX_BASE}/api/v5/authorization/sources/file" | jq -r .rules
   ```

4. **Enable Built-in Database Authentication on Port 1883**:
   Enable the password-based authenticator.
   > **Confirmed Shape (EMQX 6.2.0 REST API)**: `PUT /api/v5/authentication/password_based%3Abuilt_in_database` requires the GET response payload **minus the `"id"` field** (leaving `id` present fails with `400 unknown_field`; stripping `mechanism`/`backend` fails with `400 missing_mechanism_field`), with `"enable": true`. Returns `204 No Content`.
   ```bash
   # Fetch current config, strip id, set enable: true, and PUT back
   curl -s -u "$EMQX_API_KEY:$EMQX_API_SECRET" \
     "${EMQX_BASE}/api/v5/authentication/password_based%3Abuilt_in_database" \
     | jq 'del(.id) | .enable = true' > /tmp/s2_authn_enable.json

   curl -s -i -X PUT -u "$EMQX_API_KEY:$EMQX_API_SECRET" \
     -H "Content-Type: application/json" \
     -d @/tmp/s2_authn_enable.json \
     "${EMQX_BASE}/api/v5/authentication/password_based%3Abuilt_in_database"
   ```

5. **Per-Principal Authorization Updates via REST (Built-in Database)**:
   When updating rule sets for an existing principal (or updating credentials/rules post-seeding):
   > **Confirmed Shape (EMQX 6.2.0 REST API)**:
   > - Endpoint: `PUT /api/v5/authorization/sources/built_in_database/rules/users/{username}`
   > - Body: Single envelope `{"username": "<username>", "rules": [...]}`.
   > - Traps:
   >   - `POST` on an existing user returns `409 Conflict`.
   >   - Bare rules array `[...]` returns `400 required_field username`.
   >   - Array-envelope `[{"username":...}]` returns `400 bad_array_index_keys` (array envelope is for creation-style `POST` only).

> **CAUTIONARY NOTE (2026-11-03 01:00 Incident — Door Flap & Deny Action)**:
> Following the S2 flip, `keygate-frontdoor` entered a 180s disconnect loop (the "bugle concert") while its physical uptime was completely continuous.
> 
> Root cause: the CLI-seeded ACL rule template was incomplete—missing `publish access/{id}/log`, `subscribe access/{id}/presence`, and the `access/{id}/ota/*` family. Because `access/{id}/log` publishes were denied, heartbeats never arrived. Because `access/{id}/presence` subscribe was denied, self-echo was lost, causing the firmware's pump offline check to break the MQTT session every 180s.
> 
> **Critical Broker Trap**: With global `deny_action: "ignore"`, denied QoS 1 publishes are **PUBACK'd by the broker and then silently dropped**—giving zero client-side socket or protocol error indication.
> 
> Always diff a seeded principal's rules against the device's actual topic census (its full publish and subscribe lists) before relying on them in production. Ensure every device has the full canonical 20-rule set.

#### 6.4 Verification Ladder

Verify each rung of the ladder before declaring the flip successful:

##### Rung A: Anonymous Connections are REJECTED on Port 1883
```bash
# Connecting without credentials must fail immediately
mosquitto_sub -h 10.7.1.106 -p 1883 -t "access/+/log" -W 5
# Expected output: Connection error / Not authorized (CONNACK rc 4 or 5)
```

##### Rung B: Invalid Credentials are REJECTED
```bash
mosquitto_sub -h 10.7.1.106 -p 1883 -u "fakeuser" -P "fakepass" -t "access/+/log" -W 5
# Expected output: Connection refused: Not authorized
```

##### Rung C: Guest Principal Connects, Observes, and Rings Bell
1. **Guest subscribe succeeds for observation topics**:
   ```bash
   mosquitto_sub -h 10.7.1.106 -p 1883 -u "guest" -P "<guest_password>" -t "access/+/log" -W 5
   mosquitto_sub -h 10.7.1.106 -p 1883 -u "guest" -P "<guest_password>" -t "keygate/v2/+/hello" -W 5
   # Expected output: Subscribes cleanly without error
   ```
2. **Guest publish to `bell` succeeds**:
   ```bash
   mosquitto_pub -h 10.7.1.106 -p 1883 -u "guest" -P "<guest_password>" -t "bell" -m "ring" -q 1
   # Expected output: Publish accepted; bell rings
   ```
3. **Guest publish to sensitive topics is REJECTED**:
   ```bash
   mosquitto_pub -h 10.7.1.106 -p 1883 -u "guest" -P "<guest_password>" -t "access/keygate-frontdoor/cmd" -m '{"pulse":3000}' -q 1
   # Expected output: Publish dropped / error rc 128 (Not authorized)
   ```

##### Rung D: Operational Principal (`keygate-ops`) Succeeds
```bash
mosquitto_sub -h 10.7.1.106 -p 1883 -u "keygate-ops" -P "<ops_password>" -t "keygate/v2/+/hello" -W 5
# Expected output: Successfully subscribes without error
```

##### Rung E: Door Reader Reconnects and Hellos Resume on 1883
Within ~60 seconds (door retry cadence), `keygate-frontdoor` connects using embedded credentials:
```bash
mosquitto_sub -h 10.7.1.106 -p 1883 -u "keygate-ops" -P "<ops_password>" -t "keygate/v2/keygate-frontdoor/hello" -C 1
```
**Expected output**: Hello JSON containing `git_sha`, `roster_gen`, and `key_versions: [1]`.

##### Rung F: Verifier Reconnects & Ingests Events on 1883
Check verifier container status and logs on `10.7.1.25`:
```bash
ssh link-docker "cd /opt/access-control-verifier && docker compose restart verifier"
ssh link-docker "docker logs --tail 50 -f access-control-verifier"
```
**Expected output**:
- Log indicates successful MQTT connection to `10.7.1.106:1883`.
- Ingestion of door presence: `presence online reader=keygate-frontdoor`.
- Ingestion of hello: `v2 hello processed device=keygate-frontdoor`.

##### Rung G: Supervised Physical Tap Verification
1. Perform one live physical card tap with a provisioned member fob at the front door.
2. In a separate terminal, watch telemetry using the guest principal:
   ```bash
   mosquitto_sub -h 10.7.1.106 -p 1883 -u "guest" -P "<guest_password>" -t "keygate/v2/+/tap" -v
   ```
3. **Expected output**:
   - Relay energizes (≤300 ms grant latency).
   - Tap message appears on the guest subscriber.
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

3. **Verify Reconnect**:
   Verify anonymous `mosquitto_sub` succeeds again on 1883 and readers reconnect. Restart the verifier container if needed (`docker compose restart verifier`).

#### 6.6 Post-S2 Operations

All administrative tools, operational scripts, and member tools connecting over MQTT now target port 1883 with credentials:
- **OTA Pushes**: Firmware pushes via `ota-push.py` target port 1883 with ops credentials:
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
- **Member / Demo Monitoring & Doorbell**: Members and visitors point MQTT Explorer, scripts, or apps to `10.7.1.106:1883` using username `guest` and the public password from `/root/keygate-emqx-ops.env` (published in wiki) to view door activity or trigger the bell (`bell` topic).
- **Unpause Monitors**: Unpause Uptime Kuma monitors once verification completes.

#### 6.7 Broker access: open by default, keygate topics opt in

Owner policy (2026-12-15): the broker stays open — any client, any or no
username, no password, may use any topic. Only keygate control topics opt
in to auth. **APPLIED 2026-12-15** (end state and verification below);
the text that follows was the proposal, kept for the reasoning. Every
primitive below is exposed by this EMQX 6.2 install (`GET
/api-docs/swagger.json`): per-listener `enable_authn`, new TCP listeners,
`{listener, "<id>"}` conditions in the file ACL, and source reordering
(`POST /authorization/sources/file/move {"position":"front"}`).

**Why the current deny list cannot deliver it.** Authorization matches on
the `username` field of CONNECT and the per-principal database rules are
consulted first, so a claimed username gets that principal's rules. On a
listener where nobody is authenticated there is no such thing as a rule
that applies only to "unauthenticated" clients.

**Design — two listeners, file ACL first.**

| Listener | Port | `enable_authn` | Who | Rules that apply |
| :--- | :--- | :--- | :--- | :--- |
| `tcp:default` (+ `ssl`, `ws`, `wss` defaults) | 1883 / 8883 / 8083 / 8084 | `false` | makers, `esp_bell`, experiments | file: deny keygate control, then allow everything else |
| `tcp:keygate` (new) | 1884 | `true` | `verifier`, readers, `keygate-ops` | file falls through → built-in-database per-principal rules → `no_match: deny` |

File source (replaces the current deny list; **no trailing `{allow, all}`**):

```erlang
%% EMQX defaults: dashboard and loopback
{allow, {username, {re, "^dashboard$"}}, subscribe, ["$SYS/#"]}.
{allow, {ipaddr, "127.0.0.1"}, all, ["$SYS/#", "#"]}.
{deny, all, subscribe, ["$SYS/#", {eq, "#"}, {eq, "+/#"}]}.

%% Maker listeners: anything goes except keygate control.
{deny, {listener, "tcp:default"}, publish,
       ["access/+/auth", "access/+/cmd", "access/+/acl", "access/+/presence",
        "access/+/log", "access/+/ota/#",
        "writer/+/job", "writer/+/claim", "writer/+/done",
        "keygate/v2/#"]}.
{deny, {listener, "tcp:default"}, subscribe,
       ["access/+/ota/#", "writer/+/job", "writer/+/claim", "writer/+/done",
        "keygate/v2/+/commission", "keygate/v2/+/sync"]}.
{allow, {listener, "tcp:default"}}.
%% Repeat the three listener rules for ssl:default / ws:default / wss:default
%% (or wrap the listener tests in {or, [...]}). Nothing else follows: on
%% tcp:keygate only verified principals' built-in-database rules apply.
```

A maker-port client is decided by the file (denied at the control topics,
allowed everywhere else) and never reaches the database, so a claimed
username buys nothing. A keygate-port client skips all of it (different
listener) and is judged by the verified username's database rules — the
sets `emqx-device` already manages.

What each gate protects:

- **publish `access/+/cmd`** — opens the door. **`access/+/acl`, `auth`, `presence`, `log`, `ota/#`** — impersonating a reader.
- **publish `keygate/v2/#`** — `sync` injects roster entries, `commission` feeds a reader a master key, `ack` forges verifier verdicts.
- **publish `writer/+/job|claim|done`** — the provisioning protocol.
- **subscribe `keygate/v2/+/commission`** — carries the master key in clear. **`writer/+/job|claim`** — carry per-card keys during provisioning. **`access/+/ota/data`** — reader firmware images embed the Wi-Fi and MQTT passwords. **`keygate/v2/+/sync`** — the roster (card UIDs and validity); open to watchers if preferred — drop it from the deny list.

`bell`, `access/+/log`, `keygate/v2/+/hello|tap|report|diag` stay open to
everyone, so watching the keygates work and ringing the bell need no
account. `esp_bell` keeps connecting anonymously to 1883 — no BELL firmware
change.

**Rollout (zero door downtime beyond one OTA reboot; each step reverts on its own):**

1. `POST /api/v5/listeners` — `{"type":"tcp","name":"keygate","bind":"0.0.0.0:1884","enable_authn":true}`.
2. Set passwords in the authenticator's user database for `verifier` (its `MQTT_PASSWORD`), `keygate-frontdoor` (**new** — the old one was displayed in an operator session on 2026-12-14) and `keygate-ops` (new; store as `KEYGATE_OPS_MQTT_PASSWORD` in `/root/keygate-emqx-ops.env`). No effect while authn is off.
3. Build the reader with `MQTT_PORT=1884` and the new password, OTA it (door reboots once, comes back on 1884). `ota-push.py` needs a `--port` and connects as `keygate-ops`.
4. Verifier `.env`: `MQTT_PORT=1884`; restart (pause monitors).
5. Replace the file rules, then move the file source to the front.
6. Enable the authenticator (`PUT /api/v5/authentication/password_based%3Abuilt_in_database` with `enable: true`). Set `enable_authn: false` on `ssl:default`, `ws:default`, `wss:default`.
7. Verify **from the members VLAN, never loopback**: anonymous → `bell` publish delivered, `access/#` subscribe granted; anonymous → `access/x/cmd` publish dropped; claimed `verifier` on 1883 → dropped; on 1884 wrong password → CONNACK refused; `verifier` with password → rules honoured.
8. Update the wiki's guest instructions (no username/password needed any more) and this runbook.

**Not closed by this design** (accepted under "LAN is relatively trusted"):
the loopback allow rule (any process on the broker host can do anything),
and makers may still publish to arbitrary non-keygate topics on the open
port.

**One-point check before relying on step 5:** a listener with
`enable_authn: false` must still pass the CONNECT `username` through to
authorization for the database lookup to be bypassable — that is exactly
what the 2026-12-14 probe showed with the global authenticator off, and
why the file source has to sit in front.

**Applied end state (2026-12-15):**

- Listeners (runtime truth in `/var/lib/emqx/configs/cluster.hocon`; the REST `GET /listeners` omits `enable_authn`): `tcp:default` 1883, `ssl:default` 8883, `ws:default` 8083, `wss:default` 8084 → `enable_authn = false`; `tcp:keygate` 1884 → `enable_authn = true`; authenticator `password_based:built_in_database` enabled.
- Authz sources: `['file', 'built_in_database']`. File rules (previous file saved at `/root/acl-file-before-open-by-default.json`; rollback `python3 /root/emqx_authz_swap.py rollback /root/acl-file-before-open-by-default.json`): EMQX defaults (dashboard, loopback, `$SYS` denies), then three rules for the maker listeners `{'or', [{listener, "tcp:default"}, {listener, "ssl:default"}, {listener, "ws:default"}, {listener, "wss:default"}]}` — deny publish (`access/+/auth|cmd|acl|presence|log|ota/#`, `writer/+/job|claim|done`, `keygate/v2/#`), deny subscribe (`access/+/ota/#`, `writer/+/job|claim|done`, `keygate/v2/+/commission`), allow all `["#"]`. No trailing `{allow, all}`. `keygate/v2/+/sync` is deliberately OPEN to makers (owner decision). The `{'or', [...]}` atom must be quoted — bare `or` is an Erlang keyword and fails validation. The built-in-database per-principal rules (verifier 12, keygate-frontdoor 23, keygate-ops 6, guest 3, bell 1) are unchanged and now reachable only from `tcp:keygate`.
- Passwords: `verifier` = its `MQTT_PASSWORD` in `/opt/access-control-verifier/.env`; `keygate-frontdoor` rotated (32-hex in `/root/keygate-frontdoor-mqtt.env` on the broker; embedded in reader `144978f`; the local gitignored `.env.frontdoor` holds the same); `keygate-ops` rotated (`/root/keygate-ops-mqtt.env` on the broker). `guest` / `bell` users stay in the authenticator DB but are unused for anonymous access.
- Verifier: `MQTT_PORT=1884` in `/opt/access-control-verifier/.env` (backup `.env.before-1884.bak`), container recreated; session survived the cutover, 0 MQTT errors.
- Reader: `keygate-frontdoor` built with `KEYGATE_CHIP=esp32 KEYGATE_ENV=.env.frontdoor` (`MQTT_PORT=1884` + rotated password), image `keygate-frontdoor-144978f.bin`, OTA'd (hello-confirmed); reconnected on `tcp:keygate` and kept its session through the ACL and authn cutover.
- `esp_bell` and other maker clients stay on 1883 anonymously — no BELL firmware change.
- OTA pushes to the front door now go through the authenticated listener: `python3 scripts/ota-push.py <image> keygate-frontdoor 10.7.1.106 --port 1884 --prod --user keygate-ops --pass "$KEYGATE_OPS_MQTT_PASSWORD"` (run where the ops password is known, e.g. the broker host).
- Helpers left on the broker host (`/root`): `emqx_acl.py` (per-principal rules show / add-bell), `emqx_user_pw.py` (list / set / gen authenticator passwords — never prints them), `emqx_listener.py` (show / add-keygate / authn / rm-keygate), `emqx_authz_swap.py` (apply / show / rollback file rules), `emqx_authn_toggle.py` (enable / disable / show authenticator), `oneuptime_mon.py` (monitor pause / resume); backups `acl-keygate-frontdoor-before-bell.json`, `acl-file-before-open-by-default.json`, `keygate-frontdoor-mqtt.env`, `keygate-ops-mqtt.env`.
- Verification from the members VLAN (never loopback — the loopback rule allows everything): anonymous 1883 subscribe `bell` / `access/+/log` / `keygate/v2/+/sync` granted, `commission` / `writer/+/job` / `access/+/ota/data` refused; anonymous 1883 publish `oc/*` delivered, `keygate/v2/*` dropped; claimed `verifier` / `keygate-frontdoor` on 1883 dropped / refused on every keygate topic; 1884 anonymous and wrong / empty passwords → CONNACK refused; 1884 `verifier` and `keygate-frontdoor` real passwords → connected, DB rules honoured (`access/oc-nonexistent/cmd` delivered for verifier, reader `diag` delivered).
- Residual: the `guest` password in the wiki is no longer needed by makers (wiki still to update); EMQX's loopback default rule still allows everything from the broker host; 1883 clients can still assert any username — the file rules make that irrelevant.

#### 6.8 OTA pushes: confirm by hello, not the banner (2026-12-15)

`scripts/ota-push.py` (keygate-esp-access-devices) used to declare success
on a `fw git:<sha>` line on `access/<id>/log`. That banner no longer reaches
MQTT — the reconnect flush is the last 12 ring lines and boot verbosity
outgrew it — so the 2026-12-15 front-door push was confirmed by three
hellos the script ignored and "retried" three times, each retry erasing
the other OTA slot (the rollback image) and rebooting the door. The script
now succeeds on a `keygate/v2/{id}/hello` whose `git_sha` matches
`--sha` or the `<device>-<sha>.bin` filename, retries on `ota: verify
FAILED`, and stops (exit 4) on a different sha. Name images
`<device>-<sha>.bin`. `scripts/ota-push-selftest.sh` exercises it against
`scripts/ota-fake-device.py` on a real broker (11 checks).

Consequences seen in the field, for the next push: while an OTA transfer
is active the reader pauses heartbeat-gated work — probation confirm,
presence refresh, outbox flush — and the probation deadline is not
enforced inside the connected loop, so a reader that boots probation-pending
straight into a transfer stays unconfirmed until the transfer ends or
aborts (`ota: RX timeout — aborting` after `RX_TIMEOUT_MS` idle). A single
clean push does both within ~70 s of boot.

#### 6.9 A consult ack carries no verdict (2026-12-15)

The v2 consult ack hands the device roster state, not a decision: the
reader derives grant/deny from `status` and `active_until` alone. Until
0.6.1 the verifier answered every consult for a known tag with the tag
row, so a member whose `members` row the sync had pruned came back as
`status: "active"` + `active_until: null`. A reader scores "no expiry to
check" as a grant (`FLAG_EXPIRY_ABSENT`), so it opened the door while
`effective_access` had just denied the same tap as `expired_membership`.
The verifier logged `denied/expired` while the latch opened; nothing in
the ack said the door had been refused.

Field case: tag `042c35ba851b90`, `member_key 7` (Connor, contact 6),
every CiviCRM membership Expired or Cancelled, absent from `Current
Members` since the sync pruned the row on 2026-12-02. The tag stayed
`active` in `tags`, so the consult had a tag row to answer with.

Fixed in 0.6.1:

- `ack_entry_for()` returns a non-active entry for a denied consult, which
  readers map to `FLAG_REVOKED` → `inactive`.
- The roster projection marks a missing `members` row as revoked instead of
  `FLAG_EXPIRY_ABSENT` (roster-event emit and full snapshot).
- Reader firmware (`entry_denial()`, `c0f9a0a`) treats `FLAG_EXPIRY_ABSENT`
  as `expired` in both the local and ack paths, which previously carried
  separate copies of the policy. Time uncertainty still fails open on a
  cached expiry date; it no longer excuses a missing membership row.

Reading a tap after this change: the consult row in `tap_reports` shows the
verifier's verdict (`denied` / `expired`), and the ring log on
`access/<device>/log` shows the door's own decision. Expect
`DENY (+N ms since tap): inactive` on 0.6.1 + pre-`c0f9a0a` firmware, and
`DENY (+N ms since tap): expired` on `c0f9a0a`.

Confirmed in the field at 13:48 local on 2026-12-15 (`c0f9a0a` + 0.6.1),
same tag, same door:

```
[tap] misread debounce exhausted — committing unknown_tag deny
[wal] append tap_seq:27
tap local=deny/unknown_tag
DENY (+478 ms since tap): expired
[piezo] play verdict Denied (immediate)
```

The latch stayed locked. Note what the log also shows: `tap_seq:27` was a
**reused id** — the verifier replayed a `granted` from 2026-10-31 for it
(see §6.10) and only the firmware's `expired` verdict kept the door shut.
The local path had denied as `unknown_tag` after the misread debounce, so
both paths agreed by different routes.

Two things this does not fix:

- ~~The door's actual outcome is recorded nowhere~~ **fixed in 0.6.4**.
  The reader publishes its final decision as a `report` after acting, but
  the report reuses the consult's tap_id (`<device>:<seq>`), and
  `ingest_tap_report` treated any repeated tap_id as a duplicate
  (deliberately, for QoS1 redelivery), so the report was dropped:
  `tap_reports` held the verifier's verdict only, and nothing said whether
  the latch actually fired (2026-12-15: the consult row said `denied`
  while the latch was open, and nothing in the database contradicted it).
  0.6.4 rekeys `tap_reports` to `(tap_id, kind)` — a redelivery repeats
  both, so idempotency is unchanged — stores the report as its own row,
  and raises a `verdict_mismatch` anomaly when a report contradicts its
  consult. The mismatches you should expect are the legitimate ones: a
  reader granting on a stale roster (multi-day offline past a member's
  synced expiry, or a member provisioned elsewhere that has not synced
  yet).
- A reader offline at consult time falls back to its cached entry. That
  entry used to carry the *invented* expiry (`now + acl_expiry_days`), so
  a lapsed member could open the door until that cached date passed.
  0.8.0 drives `active_until` from the CiviCRM membership end date (see
  §6.13), which bounds the offline window by the membership itself.
  Pruning still happens only via the sync's CiviCRM view (the Authentik
  group is refreshed at sign-in), but a group member whose CiviCRM
  memberships have all lapsed is pruned hourly regardless of sign-in.

#### 6.10 A reused tap_id replayed an old verdict (2026-12-15, 0.6.2–0.6.3)

The reader numbers taps from its outbox: `next_tap_seq` is the highest
`tap_seq` present at boot plus one, and the tap_id is `<device>:<seq>`.
Compaction erases the whole outbox and rewrites only unacked records, so
an outbox that was fully acknowledged and then compacted comes back
**empty** — and numbering restarts at 1. The verifier answered any
repeated tap_id with the stored verdict, on the assumption that a repeat
is a retry (QoS1 redelivery, outbox replay after reboot).

Field case, minutes after the 0.6.1 OTA: the reader appended
`keygate-frontdoor:23`, an id a tap from **2026-10-31** already owned
(`uid 04754f621e1890`, counter 40, `granted`). The verifier replayed that
October grant, the relay fired at +290 ms, and no row was written for the
live tap — the consult was never evaluated, so the audit trail lost it
entirely. (The live tap then denied at 13:48 on the new firmware, because
the ack still carried no expiry.)

Fixed in three parts, all needed:

- Verifier **0.6.2**: a repeat is a retry only when uid **and** counter
  match. Anything else is a collision — record a `tap_id_collision`
  anomaly, judge the tap on its own evidence, and store it under
  `<tap_id>#<counter>` so it stays auditable. The ack still echoes the
  original tap_id, which the device's outbox watermark keys off.
- Reader firmware (**`d7fa3aa`** merged): an append-only sequence-mark
  log in the reserved scratch region (`0x3E000..0x40000`, two sectors,
  16 B `magic|seq|crc32` records) survives compaction and reboot, so the
  number only ever moves forward. Boot takes `max(outbox scan, mark) + 1`.
  Marks append into one sector and rotate to the other when it fills; a
  torn write costs one mark, and a dirty slot is skipped rather than
  written over (NOR is 1→0 only).
- Verifier **0.6.3** + reader firmware **`ad77bbb`** (merge `17c6a63`):
  the mark log can only keep the number monotonic *from now on*; it
  cannot bring back history that is already gone. After the first OTA the
  door issued `keygate-frontdoor:28` while the verifier still held ids up
  to `:1110`, so every tap would have collided for the next ~1080 taps.
  Every ack now carries `seq_floor`, the highest sequence recorded for
  that device (omitted when it has no history), and the reader lifts its
  counter past it and persists the lift as a mark. A floor below the
  reader's current position is ignored.

Confirmed on the front door after both were deployed (2026-12-15 14:35):

```
[v2] publishing hello (gen: 4920, outbox: 28)
[v2] tap_seq floor adopted: next id 1111
[wal] append tap_seq:1111
```

That tap was stored as `keygate-frontdoor:1111` with no `tap_id_collision`
anomaly, and a grant on the same capture went to a current member. Before
the floor, the first tap on the mark-log build had landed as
`keygate-frontdoor:28#273` with a collision anomaly — evaluated and
denied (`expired`), so the door stayed locked, but audited under a
split id.

Residual gap: the 0.6.1 projection change (missing `members` row → revoked)
only reaches a device when that entry is **re-emitted**. Entries already
cached on a reader keep their old flags, so a lapsed member's cached entry
still carries its invented expiry and would grant if the verifier were
unreachable. An authoritative reader (`offline_verify=1`) waits for the
consult ack, which now denies, so the door is safe while the verifier is
up; closing the offline path needs the CiviCRM end date driving
`active_until` (below) and a re-emit of every tag after a projection change.

#### 6.11 The admin "Audit Log" is not a tap log (found 2026-12-15)

While walking a member through their denies it turned out the admin
panel's "Audit Log (Recent 50)" (`FIG. 06 · SYSTEM TAP LOG`) holds no
door taps at all. `record_tap`, the only writer of tap rows into
`audit_log`, is called from the retired `/v1/auth` endpoint and the
portal's web-tap path; the v2 consult/report handler writes `tap_reports`
only. What the panel actually shows: presence flaps (`online`/`offline`,
about twenty a day for the front door) and provisioning events
(`provision_armed` / `job_done` / `job_failed`, logged with
`granted`/`denied` decisions). A `granted job_done` row is a fob
enrollment completing, not a door opening — which is easy to misread.

Door tap decisions live in `tap_reports` ("Tap Reports" panel): as of
2026-12-15, 1031 consult rows (1003 granted, 28 denied) and 11 report
rows. The last true door-tap rows in `audit_log` are the v1-era
`keygate1`/`keygate2` rows ending 2026-10-29, when the broker rule was
still forwarding taps to `/v1/auth`.

0.6.4 restructures the panel itself: the Audit Log table is gone, and the
page carries three collapsed expanders instead — Access Attempts (tabbed
per keygate device, with a Source badge separating the verifier's consult
from the keygate's outcome and the member's name on every row),
Provisioning Events, and Keygate Presence; the Anomaly Feed is collapsed
too. `/v1/auth` and `EMQX_SHARED_SECRET` are removed outright; the
`access/{id}/cmd` topic stays (the admin door override publishes there,
and that override now writes an audit row instead of opening the latch
unrecorded).

0.7.0 completes the panel: every section is a collapsed expander, the
bearer-token banner is gone (Authentik session sign-in with the admin
role is the primary path; an expired browser is redirected straight into
sign-in, and bearer auth remains server-side for scripts), timestamps
render as relative time in the shop timezone with the exact stamp on
hover, override expiry is a datetime-local picker, and devices gain
`DELETE /admin/api/devices/{id}` (the stale v1-era roster rows keygate1,
keygate2 and oc-test-dev were removed; history keeps their names).

#### 6.12 A staff Allow override didn't reach the door (0.7.0)

Adding a staff Allow override made `effective_access` grant while the
door still denied — reported live on 2026-12-15 with an admin's lapsed
fob, and caught by the new `verdict_mismatch` anomaly on the first tap
(`verifier=granted (granted) vs keygate=denied (expired)`). The override
existed only in `effective_access`; neither reader path carried it:

- The projection paired `OVERRIDDEN_ALLOW` with `REVOKED` (a pruned
  member row sets the revoked flag), and the reader's revoked-first
  precedence denied the pair.
- The consult ack derived its entry from the raw tag row: a lapsed
  member's entry was `active` with no expiry — the same fail-open shape
  §6.9 fixed, this time scoring as deny instead of grant.

Fixed in 0.7.0: an ALLOW override no longer travels with the revoked
flag (an explicit tag revocation still wins — the tag-status check comes
first in both `effective_access` and the projection), and a granted
consult always acks with a checkable future expiry. Online taps work
immediately; a reader's cached entry picks up the override at its next
sync (boot or reconnect). The answer to "didn't the keygate wait for
the verifier?" is yes — it waits, then scores the roster state the
verifier sent; the state was wrong, not the waiting.




#### 6.13 Real membership end dates from CiviCRM (0.8.0)

`members.active_until` had been an invented window — sync time plus
`acl_expiry_days` (35) — since 0.5.0: it bounded offline validity but
knew nothing about when a membership actually ends. 0.8.0 replaces it
with the real thing. When `CIVICRM_API_URL` / `CIVICRM_AUTH` /
`CIVICRM_KEY` are configured, the hourly sync queries CiviCRM APIv4 for
each group member's admitted memberships (the same statuses the login
policy admits: Current/New/Grace/Pending, matched through the
`attributes.civicrm.contact_id` anchor that policy refreshes at every
login) and sets `active_until` to the latest end date. The reader's
existing grace logic (`grace_days`) applies on top; an admitted
membership without an end date (e.g. Pending) keeps the invented window.

**Grace members (0.8.1).** The first cut of this denied ACH payers:
CiviCRM puts a late-paying member into Grace by keeping their
*already-passed* end date alive, so 0.8.0's "latest end date" landed in
the past and the door denied a member CiviCRM still admits (Kimberly
Martin, end date 2026-12-13, denied on 2026-12-15). Two fixes: a Grace
row now contributes *admission only* — never its stale end date — so a
Grace member carries the invented window, bounded hourly by CiviCRM's
own status (when the status job moves them out of Grace, the next sync
prunes them); and the projection plus the consult ack now bake
`grace_days` into the entry expiry, so the door honors the verifier's
grace window for *any* membership end date. A one-time re-projection at
startup re-records every active tag's event under the new rule so
delta-synced readers converge immediately.

A group member whose CiviCRM memberships have all left the admitted
statuses has lapsed: their member row is pruned and their tags emit
revoked roster events on that cycle — CiviCRM is the membership truth;
the Authentik group is a cache. This is what finally shrinks the
"lapses are noticed only at sign-in" gap to just the group membership
itself (end dates and lapsed state now refresh hourly without any
sign-in). Two safety properties: a failed CiviCRM fetch is fail-open
(the cycle keeps the invented expiry rather than locking members out),
and the ALLOW-override rescue from 0.7.0 still applies — a pruned
member's roster event carries the ALLOW flag via the same projection.
No startup migration: `active_until` is rewritten on the next hourly
sync (first run after deploy: all 72 members converged to real dates).
