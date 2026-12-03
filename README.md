# access-control-verifier

NTAG424 DNA Door Access Verifier for 10BitWorks Makerspace.

## System Architecture

```mermaid
flowchart TD
    Card[NTAG424 DNA] -->|Tap| Reader[OSDP Door Reader]
    Reader -->|MQTT Publish| EMQX[EMQX Broker]
    EMQX -->|Webhook| Verifier[access-control-verifier]
    
    subgraph access-control-verifier
        Auth["/v1/auth"] --> MAC[SUN CMAC Verification]
        MAC --> Cache[(SQLite Offline Cache)]
        Sync[Authentik Sync Worker] <--> Cache
    end
    
    Verifier -->|MQTT Publish| DoorRelay[Door Relay Controller]
    Verifier -->|API| Authentik[Authentik IdP]
```

## Threat Model

*   **Anti-clone:** SUN CMAC over dynamic counter and card UID. Every tap generates a unique cryptographic signature.
*   **Anti-replay:** Strictly monotonic tap counter. The verifier rejects counters lower than or equal to the last seen counter for a given UID.
*   **Accepted Risks:**
    1. Master key at rest plaintext in the keygate partition (no eFuse) — mounted-reader threat model.
    2. Master transits plaintext MQTT :1883 during the commissioning window — LAN attacker with broker read access can capture it; ACLs narrow the window.
    3. `time_uncertain` taps grant on cached policy after reboot without verifier time — fail-open per user decision.
    4. Stale-access window while offline bounded by offline duration; revocation granularity is "the right day" — cross-door replay flagged on flush, not prevented.
    5. Outbox/ring overflow drops OLDEST records (door never stops; bounded audit loss, gap-flagged).
    6. If EMQX authn stays disabled: any LAN client can impersonate any device clientid (S2 recommendation records the user's call).

## Quickstart

### Environment Setup

Create a `.env` file (see `.env.example`):

```env
# See `.env.example` for the full, authoritative list.
BIND=0.0.0.0:8000
MASTER_KEY=...                 # 32-byte hex master key
EMQX_SHARED_SECRET=...         # must match the EMQX connector's `x-emqx-secret` header
MQTT_HOST=...                  # EMQX broker host (TLS 8883 by default)
MQTT_PORT=8883
MQTT_TLS=true
MQTT_USERNAME=...
MQTT_PASSWORD=...
AUTHENTIK_URL=https://auth.example.com
AUTHENTIK_TOKEN=...
```

### Running via Docker Compose

```bash
docker compose up -d
```

### Building from Source

```bash
cargo build --release
```

## Member Identity & Portal Sessions

- **Identity is the Authentik `pk`.** Every `member_key` (members, tags,
  jobs, overrides, audit_log) is the Authentik user primary key as a decimal
  string — the one identifier Authentik never changes. `members.username`
  is display-only; renaming a user never orphans a tag. The OIDC provider's
  *Sub mode* must be **"Based on user ID"** so the ID token `sub` is the pk
  (there is a REST fallback while it is not). Databases from before 0.6.0
  are remapped automatically at startup; see the runbook.
- **No sign-in card.** Any page that needs a session (`/me`, `/admin`)
  redirects straight into the Authentik flow, so a member with a live
  Authentik session lands on the page without clicking anything.
- **Durable sessions.** `SESSION_LIFETIME_HOURS` (default 720) slides: a
  visit past half-life re-issues the cookie. Sessions carrying `ADMIN_ROLE`
  use `ADMIN_SESSION_LIFETIME_HOURS` (default 12). Logout shows a
  signed-out page rather than bouncing back in.