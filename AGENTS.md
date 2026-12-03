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
