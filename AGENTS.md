# access-control-verifier — constraints

Requirements the owner has stated. Keep them true when touching the same code.

## Member identity
- Members are linked by the **Authentik `pk`** (decimal string), never by username. Every `member_key` column (`members`, `tags`, `jobs`, `overrides`, `audit_log`) holds the pk. `members.username` is display-only and must never be a join key, session key, or API identifier.
- The OIDC provider's Sub mode is "Based on user ID" (`sub` = pk). The REST fallback (`preferred_username` → pk via Authentik API) exists only for that transition; do not add new username-keyed lookups.
- The username → pk migration of pre-0.6.0 databases is automatic at startup, single-transaction, and fail-closed (exit non-zero so the container retries). The roster sync must refuse to write pk-keyed rows while `config.member_key_scheme` is `username`.

## Sign-in flow
- Any page that needs a session (`/me`, `/admin`) starts the Authentik flow by itself — no intermediate sign-in card or required click. `/me` is only rendered for a valid session.
- Logout must land on a static signed-out page, never on a page that would auto-start the flow and sign the user straight back in.
- The sign-in button label is **"Sign in"** (not "Sign In", not "Sign In with Authentik").
- Post-login destinations (`?next=`) are same-origin paths only (`safe_next_path`).

## Sessions
- Member sessions slide (default 30 days; renewed past half-life). Sessions carrying the admin role stay short (default 12 h, same sliding rule). Keep the loop guard (`keygate_oidc_attempts`) when changing `/auth/*`.

## Working in this repo
- Build/test with `CC=gcc cargo test` (this Guix host has no `cc` binary; `cc-rs` needs `CC`).
- CI runs `cargo fmt --check` and `cargo clippy --all-targets -- -D warnings`; keep both clean.
- The local toolchain (Guix rustc 1.93) is older than CI's `dtolnay/rust-toolchain@stable` (clippy 1.100 as of 2026-12). Local clippy being clean does not guarantee CI: validate with a PR's CI run before pushing to `main` (e.g. `result_large_err` only fired on CI).
- `cargo-audit` in CI has been red since 0.5.4 on dependency advisories (cookie, libsqlite3-sys, url, tokio, chrono-unmaintained) — not caused by feature work; raise it rather than ignoring new ones.
- Release flow: tag `vX.Y.Z` on `main` → `docker.yml` publishes `ghcr.io/10bitworks/access-control-verifier:X.Y.Z` → on `link-docker` (`/opt/access-control-verifier`) swap the image tag in `compose.yaml` and `docker compose pull && docker compose up -d`. Helper scripts from the 0.6.0 rollout live in `/opt/access-control-verifier/backups/` (deploy with auto-rollback, post-deploy verification, Authentik Sub mode show/set).

## MQTT broker access policy (owner, 2026-12-15)
- The EMQX broker (`10.7.1.106`) is **open by default**: any client, with any or no username and no password, may publish/subscribe any topic. Makers and experimenters must never need an account or ACL setup to use it (ring `bell`, watch `access/#` and `keygate/v2/#`). Everyone on the LAN is treated as relatively trusted.
- **Only keygate control topics opt in to auth.** Publishing to them — and a few subscriptions that carry secrets — requires a *verified* principal. Do not "fix" this by re-enabling mandatory authentication for everyone.
- A username on its own is not an identity: with authentication off, per-principal ACL rules are granted to whoever asserts the username (verified 2026-12-14). Gating must be designed so that cannot matter (runbook §6.7: open listener + authenticated listener, file ACL in front).
- Never test ACLs from the broker host itself: EMQX's default file rule allows `127.0.0.1` everything.

## Doorbell card
- A plain card holding the keyword `BELL` (house pattern) or a valid ring pattern of its own (comma-separated ms, 1..=32 tokens, each ≤ 5000 ms, total ≤ 20000 ms, even index rings / odd pauses) rings the bell when tapped on a reader, as an NDEF Text record or raw block ASCII. The reader publishes `bell` itself with the card's canonical CSV; the relay is never touched and the verifier is not involved.
- Reader principals need `publish bell`. With `deny_action: ignore` a missing rule PUBACKs and drops silently — the device log still says `bell: rang`.

## OTA pushes to readers
- Success is a `keygate/v2/{id}/hello` whose `git_sha` matches the pushed build (`<device>-<sha>.bin`), never the `fw git:` banner: the reconnect flush is the last 12 ring lines and the banner falls outside it. A blind retry erases the other OTA slot (the rollback image) and reboots the door (2026-12-15: three flashes of one image).
- `scripts/ota-push-selftest.sh` (keygate-esp-access-devices) covers the script against a fake device; run it after touching `ota-push.py`.
