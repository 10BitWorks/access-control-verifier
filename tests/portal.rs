use access_control_verifier::api::{AppState, NoopSink};
use access_control_verifier::crypto::{cmac_for, Key, TapCounter, Uid};
use access_control_verifier::portal::{
    verify_session_token, SessionClaims, OIDC_COOKIE_NAME, SESSION_COOKIE_NAME,
};
use access_control_verifier::store::Store;
use axum::{
    body::Body,
    http::{header, HeaderMap, Request, StatusCode},
};
use jsonwebtoken::{Algorithm, EncodingKey, Header};
use serde_json::{json, Value};
use std::sync::{Arc, Mutex};
use tempfile::NamedTempFile;
use tower::ServiceExt;
use wiremock::matchers::{method, path};
use wiremock::{Mock, MockServer, ResponseTemplate};

const MASTER_HEX: &str = "000102030405060708090a0b0c0d0e0f";
const TEST_SECRET: &str = "test-session-secret-key-123456789";

struct TestFixture {
    app: axum::Router,
    _db: NamedTempFile,
    store: Arc<Mutex<Store>>,
    /// Held (never read) for the fixture's lifetime — see ENV_LOCK.
    #[allow(dead_code)]
    env_guard: std::sync::MutexGuard<'static, ()>,
}

/// See `TestFixture::env_guard`.
static ENV_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

/// Session cookie as the callback issues it: `member_key` is the Authentik
/// pk, `username` the display login name.
fn create_session_cookie(member_key: &str, username: &str, roles: Vec<String>) -> String {
    let now = chrono::Utc::now().timestamp() as usize;
    let claims = SessionClaims {
        sub: member_key.to_string(),
        member_key: member_key.to_string(),
        username: username.to_string(),
        roles,
        exp: now + 3600,
        iat: now,
    };
    let token = jsonwebtoken::encode(
        &Header::default(),
        &claims,
        &EncodingKey::from_secret(TEST_SECRET.as_bytes()),
    )
    .unwrap();
    format!("{SESSION_COOKIE_NAME}={token}")
}

fn alice_cookie() -> String {
    create_session_cookie("1", "alice", vec!["Regular".to_string()])
}

/// Seed a roster row the way the sync writes it since 0.6.0 (pk key,
/// username alongside).
fn seed_member(
    store: &mut access_control_verifier::store::Store,
    pk: &str,
    username: &str,
    name: &str,
    active_until: &str,
) {
    store
        .conn_mut()
        .execute(
            "INSERT INTO members (member_key, username, display_name, active_until, source)
             VALUES (?1, ?2, ?3, ?4, 'authentik')",
            rusqlite::params![pk, username, name, active_until],
        )
        .unwrap();
}

fn setup_test_app() -> TestFixture {
    let env_guard = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    unsafe {
        std::env::set_var("AUTHENTIK_ISSUER", "https://auth.example.com");
        std::env::set_var("AUTHENTIK_CLIENT_ID", "test-client-id");
        std::env::set_var("AUTHENTIK_CLIENT_SECRET", "test-client-secret");
        std::env::set_var("PUBLIC_URL", "https://keys.example.com");
        std::env::set_var("SESSION_SECRET", TEST_SECRET);
        std::env::set_var("SESSION_LIFETIME_HOURS", "12");
        std::env::set_var("ADMIN_ROLE", "Onboarders");
        std::env::set_var("ADMIN_BEARER_TOKEN", "test-admin-token");
    }

    let db = NamedTempFile::new().expect("temp db file");
    let store = Store::open(db.path()).expect("store opens");
    let store = Arc::new(Mutex::new(store));

    let state = AppState {
        store: store.clone(),
        master: Key::from_hex(MASTER_HEX).unwrap(),
        secret: "secret".to_string(),
        sink: Arc::new(NoopSink),
        jobs: Arc::new(access_control_verifier::writer::NoopJobPublisher),
    };

    let app = access_control_verifier::app(state, None);

    TestFixture {
        app,
        _db: db,
        store,
        env_guard,
    }
}

async fn get_request(
    app: &axum::Router,
    uri: &str,
    cookie: Option<&str>,
) -> (StatusCode, Value, HeaderMap) {
    let mut builder = Request::builder().uri(uri);
    if let Some(c) = cookie {
        builder = builder.header(header::COOKIE, c);
    }
    let req = builder.body(Body::empty()).unwrap();
    let res = app.clone().oneshot(req).await.unwrap();
    let status = res.status();
    let headers = res.headers().clone();
    let bytes = axum::body::to_bytes(res.into_body(), usize::MAX)
        .await
        .unwrap();
    let body: Value =
        serde_json::from_slice(&bytes).unwrap_or(json!({ "raw": String::from_utf8_lossy(&bytes) }));
    (status, body, headers)
}

async fn post_request(
    app: &axum::Router,
    uri: &str,
    cookie: Option<&str>,
    body_val: Value,
) -> (StatusCode, Value, HeaderMap) {
    let mut builder = Request::builder()
        .method("POST")
        .uri(uri)
        .header(header::CONTENT_TYPE, "application/json");
    if let Some(c) = cookie {
        builder = builder.header(header::COOKIE, c);
    }
    let req = builder.body(Body::from(body_val.to_string())).unwrap();
    let res = app.clone().oneshot(req).await.unwrap();
    let status = res.status();
    let headers = res.headers().clone();
    let bytes = axum::body::to_bytes(res.into_body(), usize::MAX)
        .await
        .unwrap();
    let body: Value =
        serde_json::from_slice(&bytes).unwrap_or(json!({ "raw": String::from_utf8_lossy(&bytes) }));
    (status, body, headers)
}

#[test]
fn test_jwt_session_roundtrip_and_admin_role() {
    let principal = verify_session_token(
        &create_session_cookie("1", "alice", vec!["Onboarders".to_string()])
            [SESSION_COOKIE_NAME.len() + 1..],
        TEST_SECRET,
        "Onboarders",
    )
    .expect("session verifies");

    assert_eq!(principal.member_key, "1", "member identity is the pk");
    assert_eq!(principal.username, "alice");
    assert!(principal.is_admin());

    let non_admin = verify_session_token(
        &create_session_cookie("2", "bob", vec!["RegularMember".to_string()])
            [SESSION_COOKIE_NAME.len() + 1..],
        TEST_SECRET,
        "Onboarders",
    )
    .expect("session verifies");

    assert_eq!(non_admin.username, "bob");
    assert!(!non_admin.is_admin());

    // Bad signature
    let bad = verify_session_token("invalid.jwt.token", TEST_SECRET, "Onboarders");
    assert!(bad.is_none());

    // Pre-0.6.0 cookies (keyed by username, no member_key claim) must not
    // authenticate: they would look up the wrong roster row.
    let legacy = jsonwebtoken::encode(
        &Header::default(),
        &serde_json::json!({
            "sub": "alice", "username": "alice", "roles": ["Onboarders"],
            "exp": chrono::Utc::now().timestamp() + 3600, "iat": chrono::Utc::now().timestamp()
        }),
        &EncodingKey::from_secret(TEST_SECRET.as_bytes()),
    )
    .unwrap();
    assert!(verify_session_token(&legacy, TEST_SECRET, "Onboarders").is_none());
}

#[tokio::test]
async fn test_root_redirects_to_me() {
    let f = setup_test_app();
    let (status, _, headers) = get_request(&f.app, "/", None).await;
    assert_eq!(status, StatusCode::SEE_OTHER);
    assert_eq!(headers.get(header::LOCATION).unwrap(), "/me");
}

#[tokio::test]
async fn test_me_anonymous_starts_oidc_flow_without_a_button() {
    // Issue: a signed-out visit to /me showed a "Sign in for Key Card
    // Access" card even though Authentik still had a session. /me now goes
    // straight into the flow.
    let f = setup_test_app();
    let (status, _, headers) = get_request(&f.app, "/me", None).await;
    assert_eq!(status, StatusCode::SEE_OTHER);
    assert_eq!(headers.get(header::LOCATION).unwrap(), "/auth/login");
}

#[tokio::test]
async fn test_me_rejects_legacy_username_session() {
    let f = setup_test_app();
    let legacy = jsonwebtoken::encode(
        &Header::default(),
        &serde_json::json!({
            "sub": "alice", "username": "alice", "roles": [],
            "exp": chrono::Utc::now().timestamp() + 3600, "iat": chrono::Utc::now().timestamp()
        }),
        &EncodingKey::from_secret(TEST_SECRET.as_bytes()),
    )
    .unwrap();
    let (status, _, headers) = get_request(
        &f.app,
        "/me",
        Some(&format!("{SESSION_COOKIE_NAME}={legacy}")),
    )
    .await;
    assert_eq!(status, StatusCode::SEE_OTHER);
    assert_eq!(headers.get(header::LOCATION).unwrap(), "/auth/login");
}

#[tokio::test]
async fn test_me_html_renders_for_session() {
    let f = setup_test_app();
    let (status, body, headers) = get_request(&f.app, "/me", Some(&alice_cookie())).await;
    assert_eq!(status, StatusCode::OK);
    let html = body["raw"].as_str().unwrap();
    assert!(html.contains("10BitWorks Key Portal"));
    // The sign-in card is gone: /me is never rendered anonymously.
    assert!(!html.contains("Sign in for Key Card Access"));
    assert_eq!(headers.get(header::CACHE_CONTROL).unwrap(), "no-store");
}

#[tokio::test]
async fn test_me_status_unauthorized_without_session() {
    let f = setup_test_app();
    let (status, body, _) = get_request(&f.app, "/me/api/status", None).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    assert_eq!(body["error"], "unauthorized");
    assert_eq!(body["login_url"], "/auth/login");
}

#[tokio::test]
async fn test_me_status_authorized() {
    let f = setup_test_app();
    let cookie = alice_cookie();

    // Seed member (pk 1 ↔ username alice) + her tag
    {
        let mut store = f.store.lock().unwrap();
        seed_member(
            &mut store,
            "1",
            "alice",
            "Alice Liddell",
            "2099-01-01T00:00:00Z",
        );
        store.conn_mut().execute(
            "INSERT INTO tags (uid, member_key, key_version, last_counter, status, enrolled_at) VALUES ('04010203040506', '1', 1, 0, 'active', datetime('now'))",
            [],
        ).unwrap();
    }

    let (status, body, _) = get_request(&f.app, "/me/api/status", Some(&cookie)).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["principal"]["username"], "alice");
    assert_eq!(body["principal"]["member_key"], "1");
    assert_eq!(body["membership"]["username"], "alice");
    assert_eq!(body["membership"]["display_name"], "Alice Liddell");
    assert_eq!(body["is_active"], true);
    assert_eq!(body["active_tag"]["uid"], "04010203040506");
}

#[tokio::test]
async fn test_me_status_looks_member_up_by_pk_not_username() {
    // A member renames their Authentik username. The tag stays linked
    // because everything is keyed by pk.
    let f = setup_test_app();
    {
        let mut store = f.store.lock().unwrap();
        seed_member(
            &mut store,
            "7",
            "alice.new",
            "Alice Liddell",
            "2099-01-01T00:00:00Z",
        );
        store.conn_mut().execute(
            "INSERT INTO tags (uid, member_key, status, enrolled_at) VALUES ('04010203040506', '7', 'active', datetime('now'))",
            [],
        ).unwrap();
    }
    // Session carries the NEW username but the same pk.
    let cookie = create_session_cookie("7", "alice.new", vec![]);
    let (status, body, _) = get_request(&f.app, "/me/api/status", Some(&cookie)).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["active_tag"]["uid"], "04010203040506");

    // Someone else whose username merely equals alice's old one gets nothing.
    let impostor = create_session_cookie("8", "alice", vec![]);
    let (status, body, _) = get_request(&f.app, "/me/api/status", Some(&impostor)).await;
    assert_eq!(status, StatusCode::OK);
    assert!(body["active_tag"].is_null());
    assert!(body["membership"].is_null());
}

#[tokio::test]
async fn test_session_sliding_renewal() {
    // Issue: sessions died after 12h although Authentik was still signed
    // in. Past half-life, an authenticated request re-issues the cookie.
    let f = setup_test_app();
    let now = chrono::Utc::now().timestamp() as usize;
    let stale = SessionClaims {
        sub: "1".into(),
        member_key: "1".into(),
        username: "alice".into(),
        roles: vec![],
        // Fixture window is 12h (SESSION_LIFETIME_HOURS=12): issued 10h
        // ago, so still valid and past its 6h half-life.
        exp: now + 2 * 3600,
        iat: now - 10 * 3600,
    };
    let stale_token = jsonwebtoken::encode(
        &Header::default(),
        &stale,
        &EncodingKey::from_secret(TEST_SECRET.as_bytes()),
    )
    .unwrap();

    let (status, _, headers) = get_request(
        &f.app,
        "/me/api/status",
        Some(&format!("{SESSION_COOKIE_NAME}={stale_token}")),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let set_cookies: Vec<String> = headers
        .get_all(header::SET_COOKIE)
        .iter()
        .map(|c| c.to_str().unwrap().to_string())
        .collect();
    let renewed = set_cookies
        .iter()
        .find(|c| c.starts_with(&format!("{SESSION_COOKIE_NAME}=")))
        .expect("a session past half-life gets a fresh cookie");
    let renewed_token = renewed
        .strip_prefix(&format!("{SESSION_COOKIE_NAME}="))
        .unwrap()
        .split(';')
        .next()
        .unwrap();
    let claims = access_control_verifier::portal::decode_session_token(renewed_token, TEST_SECRET)
        .expect("renewed cookie verifies");
    assert_eq!(claims.member_key, "1", "renewal keeps the identity");
    assert!(claims.iat > stale.iat, "renewal re-stamps iat");
    assert!(claims.exp > stale.exp, "renewal extends exp");
    assert!(
        renewed.contains("Max-Age="),
        "cookie max-age follows the window"
    );

    // A fresh session (issued now) is not re-issued on every request.
    let (status, _, headers) = get_request(&f.app, "/me/api/status", Some(&alice_cookie())).await;
    assert_eq!(status, StatusCode::OK);
    let fresh_set: Vec<_> = headers.get_all(header::SET_COOKIE).iter().collect();
    assert!(fresh_set.is_empty(), "fresh sessions are left alone");
}

#[tokio::test]
async fn test_admin_page_anonymous_redirects_into_login_flow() {
    let f = setup_test_app();
    let (status, _, headers) = get_request(&f.app, "/admin", None).await;
    assert_eq!(status, StatusCode::SEE_OTHER);
    assert_eq!(
        headers.get(header::LOCATION).unwrap(),
        "/auth/login?next=/admin"
    );
    // The JSON API keeps its machine-readable 401.
    let (status, body, _) = get_request(&f.app, "/admin/api/tags", None).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    assert_eq!(body["error"], "unauthorized");
}

#[tokio::test]
async fn test_admin_gating_bearer_and_session() {
    let f = setup_test_app();

    // 1. Bearer token -> 200
    let builder = Request::builder()
        .uri("/admin/api/tags")
        .header(header::AUTHORIZATION, "Bearer test-admin-token");
    let req = builder.body(Body::empty()).unwrap();
    let res = f.app.clone().oneshot(req).await.unwrap();
    assert_eq!(res.status(), StatusCode::OK);

    // 2. Non-admin session -> 403 on API and HTML
    let non_admin_cookie = create_session_cookie("3", "charlie", vec!["Member".to_string()]);
    let (status, body, _) = get_request(&f.app, "/admin/api/tags", Some(&non_admin_cookie)).await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert_eq!(body["error"], "forbidden: admin role required");

    let (html_status, html_body, _) = get_request(&f.app, "/admin", Some(&non_admin_cookie)).await;
    assert_eq!(html_status, StatusCode::FORBIDDEN);
    assert!(html_body["raw"]
        .as_str()
        .unwrap()
        .contains("Admin Access Required"));

    // 3. Admin session -> 200
    let admin_cookie = create_session_cookie("9", "alice_admin", vec!["Onboarders".to_string()]);
    let (status, _, _) = get_request(&f.app, "/admin/api/tags", Some(&admin_cookie)).await;
    assert_eq!(status, StatusCode::OK);

    let (html_status, _, _) = get_request(&f.app, "/admin", Some(&admin_cookie)).await;
    assert_eq!(html_status, StatusCode::OK);
}

#[tokio::test]
async fn test_logout_shows_signed_out_page_instead_of_bouncing_back_in() {
    // Logout must not land on /me: /me would start the Authentik flow and
    // sign the user straight back in.
    let f = setup_test_app();
    let (status, _, headers) =
        post_request(&f.app, "/auth/logout", Some(&alice_cookie()), json!({})).await;
    assert_eq!(status, StatusCode::SEE_OTHER);
    assert_eq!(headers.get(header::LOCATION).unwrap(), "/auth/signed-out");
    let cleared = headers
        .get_all(header::SET_COOKIE)
        .iter()
        .any(|c| c.to_str().unwrap_or("").contains("Max-Age=0"));
    assert!(cleared, "session cookie is cleared");

    let (status, body, _) = get_request(&f.app, "/auth/signed-out", None).await;
    assert_eq!(status, StatusCode::OK);
    let html = body["raw"].as_str().unwrap();
    assert!(html.contains("Sign in"));
    assert!(html.contains("/auth/login"));
    assert!(
        !html.contains("Sign In with Authentik"),
        "button reads 'Sign in'"
    );
}

// The std MutexGuard is deliberately held across the awaited mock setups —
// it serializes env-sensitive fixtures (see ENV_LOCK); the only contention
// is other tests' fast local-HTTP setups.
#[allow(clippy::await_holding_lock)]
#[tokio::test]
async fn test_login_loop_guard() {
    // A browser that drops the flow cookie would loop
    // /me → /auth/login → Authentik → /auth/callback → /auth/login …
    // The attempts cookie stops it after MAX_LOGIN_ATTEMPTS bounces.
    let _env = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let mock = setup_oidc_callback_mock(RSA_KEY_A_N, "test-key-1", "test-key-1", "42", &_env).await;

    // 1. First attempt: redirect to the (mock) issuer, counter set to 1.
    let (status, _, headers) = get_request(&mock.app, "/auth/login", None).await;
    assert_eq!(status, StatusCode::SEE_OTHER);
    let location = headers.get(header::LOCATION).unwrap().to_str().unwrap();
    assert!(location.starts_with(&format!("{}/authorize", mock._server.uri())));
    let cookies: Vec<String> = headers
        .get_all(header::SET_COOKIE)
        .iter()
        .map(|c| c.to_str().unwrap().to_string())
        .collect();
    assert!(
        cookies
            .iter()
            .any(|c| c.contains("keygate_oidc_attempts=1")),
        "first attempt counted: {cookies:?}"
    );
    assert!(
        cookies.iter().any(|c| c.contains(OIDC_COOKIE_NAME)),
        "flow cookie set"
    );

    // 2. Attempts exhausted: an explanatory page with a Sign in button, no redirect.
    let (status, body, headers) =
        get_request(&mock.app, "/auth/login", Some("keygate_oidc_attempts=3")).await;
    assert_eq!(status, StatusCode::OK);
    assert!(headers.get(header::LOCATION).is_none(), "no redirect loop");
    let html = body["raw"].as_str().unwrap();
    assert!(html.contains("Sign-in is not completing"));
    assert!(html.contains(">Sign in<"));
}

#[tokio::test]
async fn test_safe_next_path() {
    use access_control_verifier::portal::safe_next_path;
    assert_eq!(safe_next_path(Some("/admin")), "/admin");
    assert_eq!(safe_next_path(Some("/me?x=1")), "/me?x=1");
    assert_eq!(safe_next_path(None), "/me");
    // Open-redirect shapes all fall back to /me.
    assert_eq!(safe_next_path(Some("//evil.example/x")), "/me");
    assert_eq!(safe_next_path(Some("/\\evil.example")), "/me");
    assert_eq!(safe_next_path(Some("https://evil.example")), "/me");
    assert_eq!(safe_next_path(Some("/auth/login")), "/me");
}

#[tokio::test]
async fn test_me_provision_guards_and_wildcard_device() {
    let f = setup_test_app();
    let cookie = alice_cookie();

    // 1. No session -> 401
    let (status, _, _) = post_request(&f.app, "/me/provision", None, json!({})).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);

    // 2. No member row in database -> 422
    let (status, body, _) = post_request(&f.app, "/me/provision", Some(&cookie), json!({})).await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY);
    assert!(body["error"]
        .as_str()
        .unwrap()
        .contains("No membership record"));

    // Seed expired member
    {
        let mut store = f.store.lock().unwrap();
        seed_member(&mut store, "1", "alice", "Alice", "2020-01-01T00:00:00Z");
        store.conn_mut().execute(
            "INSERT INTO devices (device_id, role, presence) VALUES ('writer-01', 'writer', 'online')",
            [],
        ).unwrap();
    }

    // 3. Member inactive -> 403
    let (status, body, _) = post_request(&f.app, "/me/provision", Some(&cookie), json!({})).await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert!(body["error"]
        .as_str()
        .unwrap()
        .contains("inactive or expired"));

    // Activate member
    {
        let mut store = f.store.lock().unwrap();
        store.conn_mut().execute(
            "UPDATE members SET active_until = datetime('now', '+30 days') WHERE member_key = '1'",
            [],
        ).unwrap();
    }

    // 4. Successful provision: creates job with TTL=60s and device_id="*"
    let (status, body, _) = post_request(&f.app, "/me/provision", Some(&cookie), json!({})).await;
    assert_eq!(status, StatusCode::CREATED);
    assert_eq!(body["status"], "ok");
    assert_eq!(body["ttl_secs"], 60);
    let job_id = body["job_id"].as_str().unwrap();

    // Check store job record: device_id should be "*" and member the pk
    {
        let mut store = f.store.lock().unwrap();
        let (job_device, job_member): (String, String) = store
            .conn_mut()
            .query_row(
                "SELECT device_id, member_key FROM jobs WHERE job_id = ?1",
                rusqlite::params![job_id],
                |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?)),
            )
            .unwrap();
        assert_eq!(job_device, "*");
        assert_eq!(job_member, "1", "job is keyed by pk");
    }

    // 5. Duplicate pending job -> 409 Conflict
    let (status, body, _) = post_request(&f.app, "/me/provision", Some(&cookie), json!({})).await;
    assert_eq!(status, StatusCode::CONFLICT);
    assert!(body["error"].as_str().unwrap().contains("already pending"));

    // 6. Claim job from writer-01 binds device_id to writer-01
    {
        let mut store = f.store.lock().unwrap();
        let now = chrono::Utc::now().to_rfc3339();
        let claim = store
            .claim_job_on_device(job_id, "04aabbccddeeff", &now, "writer-01")
            .unwrap();
        match claim {
            access_control_verifier::store::JobClaim::Claimed(j) => {
                assert_eq!(j.device_id, "writer-01");
                assert_eq!(j.uid, "04aabbccddeeff");
            }
            other => panic!("expected Claimed, got {:?}", other),
        }
    }
}

#[tokio::test]
async fn test_me_revoke_only_own_tags() {
    let f = setup_test_app();
    let alice = create_session_cookie("1", "alice", vec!["Member".to_string()]);
    let _bob = create_session_cookie("2", "bob", vec!["Member".to_string()]);

    {
        let mut store = f.store.lock().unwrap();
        seed_member(&mut store, "1", "alice", "Alice", "2099-01-01T00:00:00Z");
        seed_member(&mut store, "2", "bob", "Bob", "2099-01-01T00:00:00Z");
        store.conn_mut().execute(
            "INSERT INTO tags (uid, member_key, status, enrolled_at) VALUES ('alice_tag', '1', 'active', datetime('now')), ('bob_tag', '2', 'active', datetime('now'))",
            [],
        ).unwrap();
    }

    // Alice revokes own tag
    let (status, body, _) = post_request(&f.app, "/me/revoke", Some(&alice), json!({})).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["revoked_uids"], json!(["alice_tag"]));

    // Verify Bob's tag is still active and Alice's tag is revoked
    {
        let mut store = f.store.lock().unwrap();
        let alice_status: String = store
            .conn_mut()
            .query_row("SELECT status FROM tags WHERE uid = 'alice_tag'", [], |r| {
                r.get::<_, String>(0)
            })
            .unwrap();
        let bob_status: String = store
            .conn_mut()
            .query_row("SELECT status FROM tags WHERE uid = 'bob_tag'", [], |r| {
                r.get::<_, String>(0)
            })
            .unwrap();

        assert_eq!(alice_status, "revoked");
        assert_eq!(bob_status, "active");
    }
}

#[tokio::test]
async fn test_me_taps_filters_to_own_uids() {
    let f = setup_test_app();
    let alice = create_session_cookie("1", "alice", vec!["Member".to_string()]);

    {
        let mut store = f.store.lock().unwrap();
        seed_member(&mut store, "1", "alice", "Alice", "2099-01-01T00:00:00Z");
        seed_member(&mut store, "2", "bob", "Bob", "2099-01-01T00:00:00Z");
        store.conn_mut().execute(
            "INSERT INTO tags (uid, member_key, status, enrolled_at) VALUES ('alice_tag', '1', 'active', datetime('now')), ('bob_tag', '2', 'active', datetime('now'))",
            [],
        ).unwrap();
        // Record taps
        store
            .conn_mut()
            .execute(
                "INSERT INTO audit_log (ts, device_id, uid, decision, reason) VALUES 
             ('2026-10-20T10:00:00Z', 'front_door', 'alice_tag', 'granted', 'ok'),
             ('2026-10-20T11:00:00Z', 'front_door', 'bob_tag', 'granted', 'ok'),
             ('2026-10-20T12:00:00Z', 'front_door', 'alice_tag', 'denied', 'bad_cmac')",
                [],
            )
            .unwrap();
    }

    let (status, body, _) = get_request(&f.app, "/me/api/taps", Some(&alice)).await;
    assert_eq!(status, StatusCode::OK);
    let taps = body.as_array().unwrap();
    assert_eq!(taps.len(), 2);
    assert_eq!(taps[0]["uid"], "alice_tag");
    assert_eq!(taps[1]["uid"], "alice_tag");
}

// ---------------------------------------------------------------------------
// OIDC callback: ID-token signature verification via JWKS
// ---------------------------------------------------------------------------

// Test-only RSA key material (generated offline and embedded so tests need no
// runtime keygen and no extra dev-dependencies). Key A signs the mock ID
// tokens; RSA_KEY_B_N is an unrelated public modulus served by the JWKS mock
// in the wrong-key scenario.
const RSA_KEY_A_PEM: &str = "-----BEGIN PRIVATE KEY-----
MIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQDhJvJ47y9YtQFM
+3tfwVdqiWdCC4K1aysLWk5RzZtgDARy19BtCYQj9oHo7xdWYV6T0P73YdzvdA5w
cUxUNTCvsMPxRyFa9V7GRBFaB4uBhSBlzfbHJ5Gq/UZE3yonUVyUhwNhWXkocY9X
4g3zysQyrm75Ek3BztXw/3pzThzIgolMQGQ0hgB4AIlv7K65XmEBlLOcVUCypfHq
9DLWuIbpMoRiRt3FUwn1VZ+SB2/S/idrfpCHqyZxFLBmPzp1tjXheZmyDuui5EnY
vtSEN0A0c3kH06OP+HG0ylBPALg8+IOjnHEaaykdCWAX4mWMPDrOnIji0aa4jhpn
0Q9w2KzvAgMBAAECggEAA5I6E1f74MTSNfXhMZYf/FUcmawUESuXfbEbf+mqdr4K
DgZFTI1zlpxw2BB+xsR5mw+cE7FuLzAgkIEDjGxhjs/Xc8rEiSxOKgfnXI21FUNW
zbaUHPmQMm2dATem9AOy27o+f/tK1Czk8Khpvz2umf0xTmsPZ60PsKhkuVJ6W2XL
B7d0IIbAExfIUJp0pCClmaQCpwqmT4940yBTO2UYTBku4He0c/CXFTAE+dBXD6Hr
TKjNaov3b3E30o09KFEwCyX/k0dEXVmEynfkNxChY0Zv6OFWDWtVha9rlcgYf8Hy
NVWA3kJIZ9zPmn11MsDpT8eKpt2rtjNNlGQKBoIWdQKBgQD46omRQOccawwkSC/w
ho6SR/mK5riJMf0abPnh0ZlmX0JDo79MIe8vqX7zworogaIdYeECS5FK7l7gC2gt
3amMqnZkLsv0Dazo+TwuZJQwmQwakIUSAakPTAsFkrqbindhuF+h6ShlJicLd+xr
oVVzZ2O3FD2QGoIpHtSpurwLPQKBgQDnj0dNG4wGsMLLQ2BUpn0giivlGEr9o2/7
LWjteMn+IuDd87RJceD0FiBEK8K/OnYJphisUS+oL26y+2T5P235DCad/LZu/wTb
pJs7IQeNOqlylQuZX6thqmSY4I30WEJXagP+aX8vTaRHQIPn4z1zYJvWgkcb8acG
arIqt69LmwKBgDeEUAR2nlVHRuD8vLx/tmLH7M9fID9xR8tSDPWhwv4DNwtRBUSc
uPU/b5I8jLDI4Ph+sSnK4u/8dGqyAJ1iOAOorVkw2spnFm6r0BFk22xvZjSykQtw
FV3VDwxCKp6wZmoELkg1cY4F0WWMbM2goSdpIuNdf1GZp/g16SamAHTdAoGAQHfN
fBQ9SeeQdBLQEQFBOPv++Ito5XDJTn74BZVpd02ymViuSvxfitVWKmSclazrDAio
OeFoiUSbZ01CcXpNXdcaMUYYbJKngZc0eKPbfGBmqLYCQrM1/bz4wO9T1kF0Ru4H
Kp+ofzz4jbXSg47qnuK4wGII9iizPcAa1nXJYh0CgYEAlZ0Yvg1DYAvpiv7Mt4g1
i4UGj0QRvyecafNA230dIEAB0YTiPPsUv4lUsMsx27fFJ4ffejfWYqDgtSqsH84R
4lz+lgkhv9EXf5blalDeO2fw8kMT8+8VhmrhUWZrO8pxugLCrsDuRlMBJZh41GOA
L2LiJiU5CVUqSodH2eolcYI=
-----END PRIVATE KEY-----";
const RSA_KEY_A_N: &str = "4SbyeO8vWLUBTPt7X8FXaolnQguCtWsrC1pOUc2bYAwEctfQbQmEI_aB6O8XVmFek9D-92Hc73QOcHFMVDUwr7DD8UchWvVexkQRWgeLgYUgZc32xyeRqv1GRN8qJ1FclIcDYVl5KHGPV-IN88rEMq5u-RJNwc7V8P96c04cyIKJTEBkNIYAeACJb-yuuV5hAZSznFVAsqXx6vQy1riG6TKEYkbdxVMJ9VWfkgdv0v4na36Qh6smcRSwZj86dbY14XmZsg7rouRJ2L7UhDdANHN5B9Ojj_hxtMpQTwC4PPiDo5xxGmspHQlgF-JljDw6zpyI4tGmuI4aZ9EPcNis7w";
const RSA_KEY_B_N: &str = "01RBFoEQdW9_ahFugOVK2rgMr03Lw6XmdFpSzEqjl_k0cVi25Eyxj9-hbuL7v1dC7UWleUSc5I9uv6qNU16xW7X6QhbkaU9SlSjcdjRmMrGPgWmWn2FYY4vnrjHyy95Cr1aQVV_pSW4jH9oFY7dUPRxbeDdCWQj0wzgWBO2gKO7PDYEfUSNILWqMVfCDSj1vHubVimmF_OGRaM9LlHBY7vPUdObqNlfQE_sILBerqGhC48pAVNUO2Gyo4GlKQCWe_zQlf84wDlw8CTTQtPii56mOmSGCs1LG4kys7g3smZXn__G05USvnWnxtpMxgfvKg5GNC2n9Jdwag4vx1A-GFQ";

fn sign_rs256_id_token(pem: &str, kid: &str, claims: &Value) -> String {
    jsonwebtoken::encode(
        &Header {
            alg: Algorithm::RS256,
            kid: Some(kid.to_string()),
            ..Default::default()
        },
        claims,
        &EncodingKey::from_rsa_pem(pem.as_bytes()).unwrap(),
    )
    .unwrap()
}

struct OidcCallbackMock {
    app: axum::Router,
    _db: NamedTempFile,
    _server: MockServer,
    flow_cookie: String,
}

/// Mock OIDC issuer whose token endpoint returns an RS256 ID token signed by
/// key A (with `token_kid`), and whose JWKS endpoint serves a single key with
/// kid `jwks_kid` and modulus `jwks_n`. `sub` is the ID-token subject
/// (Authentik's *Sub mode*: "Based on user ID" yields the decimal pk).
async fn setup_oidc_callback_mock(
    jwks_n: &str,
    jwks_kid: &str,
    token_kid: &str,
    sub: &str,
    _env: &std::sync::MutexGuard<'static, ()>,
) -> OidcCallbackMock {
    let mock_server = MockServer::start().await;
    let issuer_url = mock_server.uri();

    unsafe {
        std::env::set_var("AUTHENTIK_ISSUER", &issuer_url);
        std::env::set_var("AUTHENTIK_CLIENT_ID", "mock-client-id");
        std::env::set_var("AUTHENTIK_CLIENT_SECRET", "mock-client-secret");
        std::env::set_var("PUBLIC_URL", "https://keys.example.com");
        std::env::set_var("SESSION_SECRET", TEST_SECRET);
        std::env::set_var("ADMIN_ROLE", "Onboarders");
        // Keep the username → pk API fallback out of the picture unless a
        // test opts in.
        std::env::remove_var("AUTHENTIK_URL");
        std::env::remove_var("AUTHENTIK_TOKEN");
    }

    // Discovery mock
    Mock::given(method("GET"))
        .and(path("/.well-known/openid-configuration"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "authorization_endpoint": format!("{}/authorize", issuer_url),
            "token_endpoint": format!("{}/token", issuer_url),
            "jwks_uri": format!("{}/jwks", issuer_url),
        })))
        .mount(&mock_server)
        .await;

    // RS256-signed ID token (iss/aud/exp/nonce match the mock issuer & flow)
    let id_token_claims = json!({
        "iss": issuer_url,
        "aud": "mock-client-id",
        "exp": (chrono::Utc::now().timestamp() + 3600),
        "nonce": "test-nonce-123",
        "sub": sub,
        "preferred_username": "mock_alice",
        "roles": ["Onboarders"]
    });
    let id_token = sign_rs256_id_token(RSA_KEY_A_PEM, token_kid, &id_token_claims);

    // Token endpoint mock
    Mock::given(method("POST"))
        .and(path("/token"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "access_token": "mock-access-token",
            "token_type": "Bearer",
            "id_token": id_token,
        })))
        .mount(&mock_server)
        .await;

    // JWKS endpoint mock
    Mock::given(method("GET"))
        .and(path("/jwks"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "keys": [{
                "kty": "RSA",
                "use": "sig",
                "alg": "RS256",
                "kid": jwks_kid,
                "n": jwks_n,
                "e": "AQAB",
            }]
        })))
        .mount(&mock_server)
        .await;

    let db = NamedTempFile::new().expect("temp db file");
    let store = Arc::new(Mutex::new(Store::open(db.path()).unwrap()));
    let state = AppState {
        store,
        master: Key::from_hex(MASTER_HEX).unwrap(),
        secret: "secret".to_string(),
        sink: Arc::new(NoopSink),
        jobs: Arc::new(access_control_verifier::writer::NoopJobPublisher),
    };
    let app = access_control_verifier::app(state, None);

    let flow_json = json!({
        "pkce_verifier": "test_pkce_verifier_string_12345678901234567890",
        "csrf_token": "test-csrf-state",
        "nonce": "test-nonce-123",
    })
    .to_string();

    OidcCallbackMock {
        app,
        _db: db,
        _server: mock_server,
        flow_cookie: format!("{OIDC_COOKIE_NAME}={flow_json}"),
    }
}

// The std MutexGuard is deliberately held across the awaited mock setups —
// it serializes env-sensitive fixtures (see ENV_LOCK); the only contention
// is other tests' fast local-HTTP setups.
#[allow(clippy::await_holding_lock)]
#[tokio::test]
async fn test_oidc_callback_verifies_id_token_signature_via_jwks() {
    // All three mock servers stay alive for the whole test: dropping one
    // could let a later MockServer::start reuse its port, and the URL-keyed
    // JWKS cache would then serve the earlier scenario's keys.
    //
    // Happy path: JWKS serves the RSA key matching the token's kid.
    let _env = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let mock_ok =
        setup_oidc_callback_mock(RSA_KEY_A_N, "test-key-1", "test-key-1", "42", &_env).await;

    // CSRF state mismatch -> 400 before token exchange / verification
    let (status, _, _) = get_request(
        &mock_ok.app,
        "/auth/callback?code=mock_code&state=wrong-state",
        Some(&mock_ok.flow_cookie),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);

    // Valid signature -> 303 redirect to /me with session cookie set
    let (status, _, headers) = get_request(
        &mock_ok.app,
        "/auth/callback?code=mock_code&state=test-csrf-state",
        Some(&mock_ok.flow_cookie),
    )
    .await;
    assert_eq!(status, StatusCode::SEE_OTHER);
    assert_eq!(headers.get(header::LOCATION).unwrap(), "/me");

    let set_cookies: Vec<String> = headers
        .get_all(header::SET_COOKIE)
        .iter()
        .map(|c| c.to_str().unwrap().to_string())
        .collect();
    let session_cookie = set_cookies
        .iter()
        .find(|c| c.starts_with(&format!("{SESSION_COOKIE_NAME}=")))
        .expect("session cookie should be set in headers");
    let session_jwt = session_cookie
        .strip_prefix(&format!("{SESSION_COOKIE_NAME}="))
        .unwrap()
        .split(';')
        .next()
        .unwrap();
    let claims = access_control_verifier::portal::decode_session_token(session_jwt, TEST_SECRET)
        .expect("issued session verifies");
    assert_eq!(
        claims.member_key, "42",
        "session is keyed by the Authentik pk"
    );
    assert_eq!(claims.sub, "42");
    assert_eq!(claims.username, "mock_alice", "username is display-only");
    assert!(session_cookie.contains("HttpOnly"), "{session_cookie}");
    assert!(session_cookie.contains("Secure"), "{session_cookie}");
    assert!(
        set_cookies
            .iter()
            .any(|c| c.contains("keygate_oidc_attempts=") && c.contains("Max-Age=0")),
        "successful sign-in clears the loop-guard counter: {set_cookies:?}"
    );

    // Unknown kid: no JWKS key matches even after the forced refresh -> 401
    let mock_kid_miss =
        setup_oidc_callback_mock(RSA_KEY_A_N, "test-key-1", "unknown-kid", "42", &_env).await;
    let (status, body, _) = get_request(
        &mock_kid_miss.app,
        "/auth/callback?code=mock_code&state=test-csrf-state",
        Some(&mock_kid_miss.flow_cookie),
    )
    .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    assert!(body["raw"]
        .as_str()
        .unwrap_or_default()
        .contains("signing key not found"));

    // Wrong key: kid matches but the JWKS key did not sign the token -> 401
    let mock_wrong_key =
        setup_oidc_callback_mock(RSA_KEY_B_N, "test-key-1", "test-key-1", "42", &_env).await;
    let (status, _, _) = get_request(
        &mock_wrong_key.app,
        "/auth/callback?code=mock_code&state=test-csrf-state",
        Some(&mock_wrong_key.flow_cookie),
    )
    .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
}

/// Flow cookie (as `/auth/login` writes it) with an optional post-login
/// destination.
fn flow_cookie_for(next: Option<&str>) -> String {
    let flow = json!({
        "pkce_verifier": "test_pkce_verifier_string_12345678901234567890",
        "csrf_token": "test-csrf-state",
        "nonce": "test-nonce-123",
        "next": next,
    });
    format!(
        "{OIDC_COOKIE_NAME}={}",
        base64_encode(flow.to_string().as_bytes())
    )
}

fn base64_encode(bytes: &[u8]) -> String {
    use base64::Engine;
    base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(bytes)
}

#[allow(clippy::await_holding_lock)]
#[tokio::test]
async fn test_login_redirect_honours_safe_next() {
    let _env = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let mock = setup_oidc_callback_mock(RSA_KEY_A_N, "test-key-1", "test-key-1", "42", &_env).await;

    // /admin (unauthenticated) bounces through /auth/login?next=/admin; the
    // flow cookie must carry that so the callback lands back on /admin.
    let (status, _, headers) = get_request(&mock.app, "/auth/login?next=%2Fadmin", None).await;
    assert_eq!(status, StatusCode::SEE_OTHER);
    let location = headers.get(header::LOCATION).unwrap().to_str().unwrap();
    assert!(
        location.starts_with(&format!("{}/authorize?", mock._server.uri())),
        "redirects to the issuer: {location}"
    );
    let flow_cookie = headers
        .get_all(header::SET_COOKIE)
        .iter()
        .map(|c| c.to_str().unwrap().to_string())
        .find(|c| c.starts_with(OIDC_COOKIE_NAME))
        .expect("flow cookie");
    assert!(flow_cookie.contains("Path=/auth/callback"), "{flow_cookie}");

    let raw = flow_cookie
        .strip_prefix(&format!("{OIDC_COOKIE_NAME}="))
        .unwrap()
        .split(';')
        .next()
        .unwrap();
    use base64::Engine;
    let decoded = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(raw)
        .expect("flow cookie is url-safe base64");
    let flow: Value = serde_json::from_slice(&decoded).unwrap();
    assert_eq!(flow["next"], "/admin", "next is carried in the flow cookie");

    // Callback lands on /admin.
    let (status, _, headers) = get_request(
        &mock.app,
        "/auth/callback?code=mock_code&state=test-csrf-state",
        Some(&flow_cookie_for(Some("/admin"))),
    )
    .await;
    assert_eq!(status, StatusCode::SEE_OTHER);
    assert_eq!(headers.get(header::LOCATION).unwrap(), "/admin");

    // Unsafe next → /me.
    let (status, _, headers) = get_request(
        &mock.app,
        "/auth/callback?code=mock_code&state=test-csrf-state",
        Some(&flow_cookie_for(Some("//evil.example/"))),
    )
    .await;
    assert_eq!(status, StatusCode::SEE_OTHER);
    assert_eq!(headers.get(header::LOCATION).unwrap(), "/me");

    // Pre-0.6.0 flow cookie (no next field) still works → /me.
    let legacy_flow = format!(
        "{OIDC_COOKIE_NAME}={}",
        base64_encode(
            json!({
                "pkce_verifier": "test_pkce_verifier_string_12345678901234567890",
                "csrf_token": "test-csrf-state",
                "nonce": "test-nonce-123"
            })
            .to_string()
            .as_bytes()
        )
    );
    let (status, _, headers) = get_request(
        &mock.app,
        "/auth/callback?code=mock_code&state=test-csrf-state",
        Some(&legacy_flow),
    )
    .await;
    assert_eq!(status, StatusCode::SEE_OTHER);
    assert_eq!(headers.get(header::LOCATION).unwrap(), "/me");
}

#[allow(clippy::await_holding_lock)]
#[tokio::test]
async fn test_callback_rejects_non_pk_sub_without_api_fallback() {
    // Provider Sub mode still "Based on the username" and no Authentik API
    // credentials: refuse with the operator-facing fix rather than keying
    // the session by a mutable username.
    let _env = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let mock =
        setup_oidc_callback_mock(RSA_KEY_A_N, "test-key-1", "test-key-1", "mock_alice", &_env)
            .await;
    let (status, body, headers) = get_request(
        &mock.app,
        "/auth/callback?code=mock_code&state=test-csrf-state",
        Some(&mock.flow_cookie),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    let raw = body["raw"].as_str().unwrap();
    assert!(raw.contains("Sub mode"), "{raw}");
    assert!(
        !headers
            .get_all(header::SET_COOKIE)
            .iter()
            .any(|c| c.to_str().unwrap_or("").starts_with(SESSION_COOKIE_NAME)),
        "no session issued"
    );
}

#[allow(clippy::await_holding_lock)]
#[tokio::test]
async fn test_callback_resolves_pk_via_authentik_api_when_sub_is_username() {
    // Provider Sub mode still "Based on the username", but the sync token
    // is configured: the IdP is asked who the username is, so login works
    // (and keeps working for renamed users) while the operator switches
    // Sub mode.
    let _env = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let mock =
        setup_oidc_callback_mock(RSA_KEY_A_N, "test-key-1", "test-key-1", "mock_alice", &_env)
            .await;
    unsafe {
        std::env::set_var("AUTHENTIK_URL", mock._server.uri());
        std::env::set_var("AUTHENTIK_TOKEN", "api-token");
    }

    Mock::given(method("GET"))
        .and(path("/api/v3/core/users/"))
        .and(wiremock::matchers::query_param("username", "mock_alice"))
        .and(wiremock::matchers::query_param("page", "1"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "pagination": { "next": null, "total_pages": 1, "current": 1 },
            "results": [ { "pk": 77, "username": "mock_alice", "name": "Mock Alice" } ]
        })))
        .expect(1)
        .mount(&mock._server)
        .await;

    let (status, _, headers) = get_request(
        &mock.app,
        "/auth/callback?code=mock_code&state=test-csrf-state",
        Some(&mock.flow_cookie),
    )
    .await;
    assert_eq!(status, StatusCode::SEE_OTHER);
    let session_cookie = headers
        .get_all(header::SET_COOKIE)
        .iter()
        .map(|c| c.to_str().unwrap().to_string())
        .find(|c| c.starts_with(&format!("{SESSION_COOKIE_NAME}=")))
        .expect("session issued");
    let jwt = session_cookie
        .strip_prefix(&format!("{SESSION_COOKIE_NAME}="))
        .unwrap()
        .split(';')
        .next()
        .unwrap();
    let claims = access_control_verifier::portal::decode_session_token(jwt, TEST_SECRET).unwrap();
    assert_eq!(claims.member_key, "77", "pk resolved through the IdP");
    assert_eq!(claims.username, "mock_alice");

    unsafe {
        std::env::remove_var("AUTHENTIK_URL");
        std::env::remove_var("AUTHENTIK_TOKEN");
    }
}

// ---------------------------------------------------------------------------
// SUN web tap landing (public /?uid=&c=&cmac=) + lost-key reporting
// ---------------------------------------------------------------------------

const TAP_UID: &str = "042c35ba851b90";

/// Seed an active member with a phone number and an enrolled tag.
fn seed_member_with_tag(f: &TestFixture) {
    let mut store = f.store.lock().unwrap();
    store
        .conn_mut()
        .execute(
            "INSERT INTO members (member_key, username, display_name, active_until, phone)
             VALUES ('5', 'alice', 'Alice Example', datetime('now', '+30 days'), '555-0100')",
            [],
        )
        .unwrap();
    store
        .enroll_tag(TAP_UID, "5", 1, "2026-10-27T00:00:00Z")
        .unwrap();
}

fn sun_params(master: &Key, counter: u32) -> (String, String) {
    let uid = Uid::from_hex(TAP_UID).unwrap();
    let cmac = cmac_for(master, &uid, &TapCounter::from_u32(counter));
    (format!("{counter:06X}"), hex::encode(cmac.0))
}

#[tokio::test]
async fn test_web_tap_renders_member_and_records_counter() {
    let f = setup_test_app();
    seed_member_with_tag(&f);
    let master = Key::from_hex(MASTER_HEX).unwrap();
    let (c, cmac) = sun_params(&master, 42);

    let uri = format!("/?uid={TAP_UID}&c={c}&cmac={cmac}");
    let (status, body, _) = get_request(&f.app, &uri, None).await;
    assert_eq!(status, StatusCode::OK);
    let html = body["raw"].as_str().unwrap();
    assert!(html.contains("Alice Example"), "member name rendered");
    assert!(html.contains("555-0100"), "phone rendered");
    assert!(html.contains("badge-active"), "door status active");
    assert!(html.contains(">42<"), "tap counter rendered");
    assert!(html.contains("Open 10Bit Apps"), "apps button rendered");
    assert!(html.contains("Report Lost Key"), "lost-key button rendered");

    // The web tap must advance the stored counter like a door tap.
    let tag = f
        .store
        .lock()
        .unwrap()
        .tag_by_uid(TAP_UID)
        .unwrap()
        .unwrap();
    assert_eq!(tag.last_counter, 42);
}

#[tokio::test]
async fn test_web_tap_bad_cmac_is_generic() {
    let f = setup_test_app();
    seed_member_with_tag(&f);

    let uri = format!("/?uid={TAP_UID}&c=00002A&cmac=0000000000000000");
    let (status, body, _) = get_request(&f.app, &uri, None).await;
    assert_eq!(status, StatusCode::OK);
    let html = body["raw"].as_str().unwrap();
    assert!(html.contains("Unrecognized Key"));
    // No member data may leak on CMAC failure.
    assert!(!html.contains("Alice Example"));
    assert!(!html.contains("555-0100"));
}

#[tokio::test]
async fn test_web_tap_unknown_uid_is_generic() {
    let f = setup_test_app();
    seed_member_with_tag(&f);
    let master = Key::from_hex(MASTER_HEX).unwrap();
    let uid = Uid::from_hex(TAP_UID).unwrap();
    let cmac = cmac_for(&master, &uid, &TapCounter::from_u32(7));

    let uri = format!("/?uid=00000000000000&c=000007&cmac={}", hex::encode(cmac.0));
    let (status, body, _) = get_request(&f.app, &uri, None).await;
    assert_eq!(status, StatusCode::OK);
    let html = body["raw"].as_str().unwrap();
    assert!(html.contains("Unrecognized Key"));
    assert!(!html.contains("Alice Example"));
}

#[tokio::test]
async fn test_report_lost_revokes_tag_and_is_replay_tolerant() {
    let f = setup_test_app();
    seed_member_with_tag(&f);
    let master = Key::from_hex(MASTER_HEX).unwrap();
    let (c, cmac) = sun_params(&master, 7);
    let payload = json!({ "uid": TAP_UID, "c": c, "cmac": cmac });

    let (status, body, _) = post_request(&f.app, "/tap/report-lost", None, payload.clone()).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["ok"], true);

    let tag = f
        .store
        .lock()
        .unwrap()
        .tag_by_uid(TAP_UID)
        .unwrap()
        .unwrap();
    assert_eq!(tag.status, "revoked");

    // The GET already recorded the counter; the report endpoint must accept
    // the same triple again without complaining about replay.
    let (status, body, _) = post_request(&f.app, "/tap/report-lost", None, payload).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["message"], "Key was already deactivated.");
}

#[tokio::test]
async fn test_report_lost_bad_cmac_rejected() {
    let f = setup_test_app();
    seed_member_with_tag(&f);

    let (status, _, _) = post_request(
        &f.app,
        "/tap/report-lost",
        None,
        json!({ "uid": TAP_UID, "c": "000007", "cmac": "0000000000000000" }),
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND);

    // Tag must remain active.
    let tag = f
        .store
        .lock()
        .unwrap()
        .tag_by_uid(TAP_UID)
        .unwrap()
        .unwrap();
    assert_eq!(tag.status, "active");
}

#[tokio::test]
async fn test_denied_tap_reports_expired_membership_when_roster_row_missing() {
    let f = setup_test_app();
    // Tag enrolled, but the member's roster row is gone (sync removed them).
    f.store
        .lock()
        .unwrap()
        .enroll_tag(TAP_UID, "ghost", 1, "2026-10-27T00:00:00Z")
        .unwrap();
    let master = Key::from_hex(MASTER_HEX).unwrap();
    let (c, cmac) = sun_params(&master, 88);

    let uri = format!("/?uid={TAP_UID}&c={c}&cmac={cmac}");
    let (status, body, _) = get_request(&f.app, &uri, None).await;
    assert_eq!(status, StatusCode::OK);
    let html = body["raw"].as_str().unwrap();
    assert!(html.contains("badge-expired"), "expired badge shown");

    // The door path records the same semantics: roster absence means the
    // membership lapsed — the person is an ex-member.
    let reason: String = f
        .store
        .lock()
        .unwrap()
        .conn_mut()
        .query_row(
            "SELECT reason FROM audit_log ORDER BY id DESC LIMIT 1",
            [],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(reason, "expired_membership");
}

#[tokio::test]
async fn test_web_tap_accepts_uppercase_card_uid() {
    // NDEF mirrors carry UPPERCASE hex UIDs; the tags table stores lowercase.
    // The tap landing must normalize (regression for the "Unrecognized Key"
    // bug on real card taps).
    let f = setup_test_app();
    seed_member_with_tag(&f);
    let master = Key::from_hex(MASTER_HEX).unwrap();
    let (c, cmac) = sun_params(&master, 5);

    let upper_uid = TAP_UID.to_ascii_uppercase();
    let uri = format!("/?uid={upper_uid}&c={c}&cmac={cmac}");
    let (status, body, _) = get_request(&f.app, &uri, None).await;
    assert_eq!(status, StatusCode::OK);
    let html = body["raw"].as_str().unwrap();
    assert!(
        html.contains("Alice Example"),
        "member rendered for uppercase UID"
    );
    assert!(!html.contains("Unrecognized Key"));

    // Report-lost accepts the uppercase UID too.
    let (status, body, _) = post_request(
        &f.app,
        "/tap/report-lost",
        None,
        json!({ "uid": upper_uid, "c": c, "cmac": cmac }),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["ok"], true);
    let tag = f
        .store
        .lock()
        .unwrap()
        .tag_by_uid(TAP_UID)
        .unwrap()
        .unwrap();
    assert_eq!(tag.status, "revoked");
}
