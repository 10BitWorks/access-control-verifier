use access_control_verifier::store::Store;
use access_control_verifier::sync::{
    migrate_member_keys_to_pk, run_sync_cycle, SyncConfig, SyncStats,
};
use anyhow::Result;
use rusqlite::OptionalExtension;
use std::sync::{Arc, Mutex};
use tempfile::NamedTempFile;
use tokio::time::Duration;
use wiremock::matchers::{header, method, path, query_param};
use wiremock::{Mock, MockServer, ResponseTemplate};

fn test_config(server_url: String) -> SyncConfig {
    SyncConfig {
        authentik_url: server_url.clone(),
        authentik_token: "test-token-123".to_string(),
        authentik_group: "status_current".to_string(),
        sync_interval_minutes: 60,
        civicrm: None,
    }
}

fn test_config_with_civi(server_url: String) -> SyncConfig {
    SyncConfig {
        civicrm: Some(access_control_verifier::sync::CiviConfig {
            api_url: format!("{server_url}/members/ajax/api4"),
            auth: "test-auth".to_string(),
            key: "test-key".to_string(),
        }),
        ..test_config(server_url)
    }
}

fn open_store(file: &NamedTempFile) -> Arc<Mutex<Store>> {
    let store = Store::open(file.path()).expect("store should open");
    Arc::new(Mutex::new(store))
}

fn db_conn(file: &NamedTempFile) -> rusqlite::Connection {
    let conn = rusqlite::Connection::open(file.path()).expect("second connection should open");
    conn.busy_timeout(std::time::Duration::from_secs(5))
        .expect("busy_timeout should set");
    conn
}

/// Seed a roster row the way 0.6.0+ writes it: keyed by pk, username
/// alongside.
fn seed_member(file: &NamedTempFile, pk: &str, username: &str, active_until: &str) {
    let conn = db_conn(file);
    conn.execute(
        "INSERT INTO members (member_key, username, display_name, active_until, source)
         VALUES (?1, ?2, ?2, ?3, 'authentik')",
        rusqlite::params![pk, username, active_until],
    )
    .expect("seed member should insert");
}

fn seed_member_forever(file: &NamedTempFile, pk: &str, username: &str) {
    seed_member(file, pk, username, "2099-01-01T00:00:00Z");
}

fn member_keys(file: &NamedTempFile) -> Vec<String> {
    let conn = db_conn(file);
    let mut stmt = conn
        .prepare("SELECT member_key FROM members ORDER BY member_key")
        .expect("prepare should succeed");
    let keys = stmt
        .query_map([], |row| row.get::<_, String>(0))
        .expect("query should succeed")
        .collect::<Result<Vec<_>, _>>()
        .expect("rows should read");
    keys
}

fn member_field(file: &NamedTempFile, key: &str, column: &str) -> String {
    let conn = db_conn(file);
    conn.query_row(
        &format!("SELECT {column} FROM members WHERE member_key = ?1"),
        rusqlite::params![key],
        |row| row.get(0),
    )
    .expect("member row should exist")
}

fn count_roster_events(file: &NamedTempFile) -> i64 {
    let conn = db_conn(file);
    conn.query_row("SELECT COUNT(*) FROM roster_events", [], |row| row.get(0))
        .expect("count roster_events should succeed")
}

fn roster_gen(file: &NamedTempFile) -> u64 {
    let conn = db_conn(file);
    conn.query_row(
        "SELECT CAST(value AS INTEGER) FROM config WHERE key = 'roster_gen'",
        [],
        |row| row.get::<_, i64>(0),
    )
    .optional()
    .expect("query config roster_gen should succeed")
    .map(|v| v.max(0) as u64)
    .unwrap_or(0)
}

fn config_value(file: &NamedTempFile, key: &str) -> Option<String> {
    let conn = db_conn(file);
    conn.query_row(
        "SELECT value FROM config WHERE key = ?1",
        rusqlite::params![key],
        |row| row.get(0),
    )
    .optional()
    .expect("query config should succeed")
}

fn seed_tag(file: &NamedTempFile, uid: &str, member_key: &str, status: &str) {
    let conn = db_conn(file);
    conn.execute(
        "INSERT INTO tags (uid, member_key, status, key_version, last_counter, entry_gen, enrolled_at)
         VALUES (?1, ?2, ?3, 1, 0, 1, '2026-01-01T00:00:00Z')",
        rusqlite::params![uid, member_key, status],
    )
    .expect("seed tag should insert");
}

fn member_keys_in(file: &NamedTempFile, table: &str) -> Vec<Option<String>> {
    let conn = db_conn(file);
    let mut stmt = conn
        .prepare(&format!("SELECT member_key FROM {table} ORDER BY rowid"))
        .unwrap();
    stmt.query_map([], |r| r.get::<_, Option<String>>(0))
        .unwrap()
        .collect::<Result<Vec<_>, _>>()
        .unwrap()
}

fn sync_state(file: &NamedTempFile) -> (Option<String>, Option<String>, Option<String>) {
    let conn = db_conn(file);
    conn.query_row(
        "SELECT last_success, last_attempt, detail FROM sync_state WHERE id = 1",
        [],
        |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
    )
    .expect("sync_state row should exist")
}

fn user(pk: u64, username: &str, name: &str) -> serde_json::Value {
    serde_json::json!({ "pk": pk, "username": username, "name": name })
}

fn one_page(results: Vec<serde_json::Value>) -> serde_json::Value {
    serde_json::json!({
        "pagination": { "next": null, "total_pages": 1, "current": 1 },
        "results": results
    })
}

#[tokio::test]
async fn test_sync_success_two_pages_three_users() {
    let mock_server = MockServer::start().await;
    let config = test_config(mock_server.uri());
    let db_file = NamedTempFile::new().unwrap();
    let store = open_store(&db_file);

    Mock::given(method("GET"))
        .and(path("/api/v3/core/users/"))
        .and(query_param("groups_by_name", "status_current"))
        .and(query_param("page", "1"))
        .and(query_param("page_size", "100"))
        .and(header("Authorization", "Bearer test-token-123"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "pagination": {
                "next": format!("{}/api/v3/core/users/?page=2", mock_server.uri()),
                "previous": null,
                "count": 3,
                "current": 1,
                "total_pages": 2
            },
            "results": [ user(1, "alice", "Alice A"), user(2, "bob", "Bob B") ]
        })))
        .mount(&mock_server)
        .await;

    Mock::given(method("GET"))
        .and(path("/api/v3/core/users/"))
        .and(query_param("groups_by_name", "status_current"))
        .and(query_param("page", "2"))
        .and(query_param("page_size", "100"))
        .and(header("Authorization", "Bearer test-token-123"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "pagination": {
                "next": null,
                "previous": format!("{}/api/v3/core/users/?page=1", mock_server.uri()),
                "count": 3,
                "current": 2,
                "total_pages": 2
            },
            "results": [ user(3, "charlie", "") ]
        })))
        .mount(&mock_server)
        .await;

    let stats: SyncStats = run_sync_cycle(store.clone(), &config)
        .await
        .expect("sync should succeed");
    assert_eq!(stats.added_or_updated, 3);
    assert_eq!(stats.removed, 0);

    // Roster rows are keyed by the Authentik pk; the username rides along.
    assert_eq!(member_keys(&db_file), vec!["1", "2", "3"]);
    assert_eq!(member_field(&db_file, "1", "username"), "alice");
    assert_eq!(member_field(&db_file, "1", "display_name"), "Alice A");
    assert_eq!(member_field(&db_file, "1", "source"), "authentik");
    assert_eq!(member_field(&db_file, "3", "display_name"), "charlie");
    assert_eq!(
        config_value(&db_file, "member_key_scheme").as_deref(),
        Some("pk")
    );

    let now_str = chrono::Utc::now().format("%Y-%m-%dT%H:%M:%SZ").to_string();
    let active_until = member_field(&db_file, "1", "active_until");
    assert!(
        active_until > now_str,
        "active_until {active_until} should be in the future (default 35 days)"
    );

    let (last_success, last_attempt, detail) = sync_state(&db_file);
    assert!(last_success.is_some(), "last_success should be set");
    assert!(last_attempt.is_some(), "last_attempt should be set");
    assert_eq!(detail.as_deref(), Some("ok"));
}

#[tokio::test]
async fn test_sync_username_change_keeps_pk_identity() {
    // The whole point of keying by pk: Authentik renames the user, the
    // roster row, the tag link and the roster generation all stay put.
    let mock_server = MockServer::start().await;
    let config = test_config(mock_server.uri());
    let db_file = NamedTempFile::new().unwrap();
    let store = open_store(&db_file);
    seed_tag(&db_file, "04010203040506", "1", "active");

    Mock::given(method("GET"))
        .and(path("/api/v3/core/users/"))
        .and(query_param("groups_by_name", "status_current"))
        .and(query_param("page", "1"))
        .respond_with(
            ResponseTemplate::new(200).set_body_json(one_page(vec![user(1, "alice", "Alice")])),
        )
        .mount(&mock_server)
        .await;
    run_sync_cycle(store.clone(), &config)
        .await
        .expect("first sync");

    // Distinguish the two responses by the group filter (a query param) so
    // the mock registry cannot serve the first page to the second run.
    let mut config2 = test_config(mock_server.uri());
    config2.authentik_group = "after_rename".to_string();
    Mock::given(method("GET"))
        .and(path("/api/v3/core/users/"))
        .and(query_param("groups_by_name", "after_rename"))
        .and(query_param("page", "1"))
        .respond_with(ResponseTemplate::new(200).set_body_json(one_page(vec![user(
            1,
            "alice.renamed",
            "Alice",
        )])))
        .mount(&mock_server)
        .await;
    let stats = run_sync_cycle(store.clone(), &config2)
        .await
        .expect("second sync");
    assert_eq!(stats.removed, 0, "a rename is not a departure");

    assert_eq!(member_keys(&db_file), vec!["1"], "still one row, same pk");
    assert_eq!(member_field(&db_file, "1", "username"), "alice.renamed");
    let tag_member: String = db_conn(&db_file)
        .query_row(
            "SELECT member_key FROM tags WHERE uid = '04010203040506'",
            [],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(tag_member, "1", "tag stays linked without a roster event");
}

#[tokio::test]
async fn test_sync_page2_error_applies_nothing() {
    let mock_server = MockServer::start().await;
    let config = test_config(mock_server.uri());
    let db_file = NamedTempFile::new().unwrap();
    let store = open_store(&db_file);
    seed_member_forever(&db_file, "1", "keeper");

    Mock::given(method("GET"))
        .and(path("/api/v3/core/groups/status_current/users/"))
        .and(query_param("page", "1"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "pagination": { "next": "page2", "total_pages": 2, "current": 1 },
            "results": [ user(7, "alice", "Alice A") ]
        })))
        .mount(&mock_server)
        .await;

    Mock::given(method("GET"))
        .and(path("/api/v3/core/groups/status_current/users/"))
        .and(query_param("page", "2"))
        .respond_with(ResponseTemplate::new(500))
        .mount(&mock_server)
        .await;

    let result: Result<SyncStats> = run_sync_cycle(store.clone(), &config).await;
    assert!(result.is_err(), "sync should fail on HTTP 500");

    assert_eq!(
        member_keys(&db_file),
        vec!["1"],
        "no page-1 users may be written on failure"
    );
    assert_eq!(
        member_field(&db_file, "1", "active_until"),
        "2099-01-01T00:00:00Z",
        "existing member rows must be untouched"
    );

    let (last_success, last_attempt, detail) = sync_state(&db_file);
    assert!(last_success.is_none(), "last_success must not be set");
    assert!(last_attempt.is_some(), "last_attempt should be updated");
    assert!(
        detail.is_some_and(|d| d != "ok"),
        "detail should record the error"
    );
}

#[tokio::test]
async fn test_sync_connection_error_cache_intact() {
    let db_file = NamedTempFile::new().unwrap();
    let config = test_config("http://127.0.0.1:1".to_string());
    let store = open_store(&db_file);
    seed_member_forever(&db_file, "1", "cached1");
    seed_member_forever(&db_file, "2", "cached2");

    let result: Result<SyncStats> = run_sync_cycle(store.clone(), &config).await;
    assert!(result.is_err(), "sync should fail on connection error");

    assert_eq!(member_keys(&db_file), vec!["1", "2"]);
    assert_eq!(
        member_field(&db_file, "1", "active_until"),
        "2099-01-01T00:00:00Z"
    );

    let (last_success, last_attempt, detail) = sync_state(&db_file);
    assert!(last_success.is_none(), "last_success must not be set");
    assert!(last_attempt.is_some(), "last_attempt should be updated");
    assert!(
        detail.is_some_and(|d| d != "ok"),
        "detail should record the error"
    );
}

#[tokio::test]
async fn test_sync_removes_stale_authentik_members_only() {
    let mock_server = MockServer::start().await;
    let config = test_config(mock_server.uri());
    let db_file = NamedTempFile::new().unwrap();
    let store = open_store(&db_file);
    seed_member(&db_file, "1", "alice", "2020-01-01T00:00:00Z");
    seed_member_forever(&db_file, "2", "bob");
    {
        // A non-authentik roster row must never be touched by the sync.
        let conn = db_conn(&db_file);
        conn.execute(
            "INSERT INTO members (member_key, username, display_name, active_until, source)
             VALUES ('manual_user', 'manual_user', 'manual_user', '2099-01-01T00:00:00Z', 'manual')",
            [],
        )
        .unwrap();
    }

    Mock::given(method("GET"))
        .and(path("/api/v3/core/users/"))
        .and(query_param("groups_by_name", "status_current"))
        .and(query_param("page", "1"))
        .respond_with(
            ResponseTemplate::new(200).set_body_json(one_page(vec![user(1, "alice", "Alice")])),
        )
        .mount(&mock_server)
        .await;

    let stats: SyncStats = run_sync_cycle(store.clone(), &config)
        .await
        .expect("sync should succeed");
    assert_eq!(stats.added_or_updated, 1);
    assert_eq!(stats.removed, 1);

    assert_eq!(member_keys(&db_file), vec!["1", "manual_user"]);
    assert_eq!(member_field(&db_file, "1", "source"), "authentik");

    let now_str = chrono::Utc::now().format("%Y-%m-%dT%H:%M:%SZ").to_string();
    let refreshed_until = member_field(&db_file, "1", "active_until");
    assert!(
        refreshed_until > now_str,
        "stale active_until {refreshed_until} must flip forward to now+acl_expiry_days"
    );
    assert_eq!(
        member_field(&db_file, "manual_user", "active_until"),
        "2099-01-01T00:00:00Z",
        "non-authentik members must not be touched"
    );

    let (last_success, _, detail) = sync_state(&db_file);
    assert!(last_success.is_some(), "last_success should be set");
    assert_eq!(detail.as_deref(), Some("ok"));
}

#[tokio::test]
async fn test_sync_timeout_cache_unchanged() {
    let mock_server = MockServer::start().await;
    let config = test_config(mock_server.uri());
    let db_file = NamedTempFile::new().unwrap();
    let store = open_store(&db_file);
    seed_member_forever(&db_file, "1", "cached1");

    Mock::given(method("GET"))
        .and(path("/api/v3/core/groups/status_current/users/"))
        .respond_with(ResponseTemplate::new(200).set_delay(Duration::from_secs(12)))
        .mount(&mock_server)
        .await;

    let result: Result<SyncStats> = run_sync_cycle(store.clone(), &config).await;
    assert!(result.is_err(), "sync should fail on timeout");

    assert_eq!(
        member_keys(&db_file),
        vec!["1"],
        "cache must stay untouched on timeout"
    );
    assert_eq!(
        member_field(&db_file, "1", "active_until"),
        "2099-01-01T00:00:00Z"
    );

    let (last_success, last_attempt, detail) = sync_state(&db_file);
    assert!(last_success.is_none(), "last_success must not be set");
    assert!(
        last_attempt.is_some(),
        "last_attempt should be updated on timeout"
    );
    assert!(
        detail.is_some_and(|d| d != "ok"),
        "detail should record the error"
    );
}

#[tokio::test]
async fn test_sync_refuses_to_write_pk_roster_over_username_keys() {
    // Defense in depth for the startup migration: a username-keyed database
    // must never receive pk-keyed roster rows (every tag would read as an
    // ex-member). The sync refuses until the marker says pk.
    let mock_server = MockServer::start().await;
    let config = test_config(mock_server.uri());
    let db_file = NamedTempFile::new().unwrap();
    let store = open_store(&db_file);
    seed_tag(&db_file, "04010203040506", "alice", "active");
    db_conn(&db_file)
        .execute(
            "INSERT INTO config (key, value) VALUES ('member_key_scheme', 'username')
             ON CONFLICT(key) DO UPDATE SET value = excluded.value",
            [],
        )
        .unwrap();

    Mock::given(method("GET"))
        .and(path("/api/v3/core/users/"))
        .respond_with(
            ResponseTemplate::new(200).set_body_json(one_page(vec![user(1, "alice", "Alice")])),
        )
        .mount(&mock_server)
        .await;

    let result = run_sync_cycle(store.clone(), &config).await;
    assert!(result.is_err(), "sync must refuse");
    assert!(
        member_keys(&db_file).is_empty(),
        "nothing may be written on top of username keys"
    );
    let (last_success, _, detail) = sync_state(&db_file);
    assert!(last_success.is_none());
    assert!(
        detail
            .as_deref()
            .is_some_and(|d| d.contains("member_key scheme")),
        "{detail:?}"
    );
}

#[tokio::test]
async fn test_sync_same_day_no_roster_bump_or_events() {
    let mock_server = MockServer::start().await;
    let config = test_config(mock_server.uri());
    let db_file = NamedTempFile::new().unwrap();
    let store = open_store(&db_file);

    seed_tag(&db_file, "04010203040506", "1", "active");

    Mock::given(method("GET"))
        .and(path("/api/v3/core/users/"))
        .and(query_param("groups_by_name", "status_current"))
        .and(query_param("page", "1"))
        .respond_with(
            ResponseTemplate::new(200).set_body_json(one_page(vec![user(1, "alice", "Alice")])),
        )
        .mount(&mock_server)
        .await;

    // Run 1: initial member creation and active_until computation
    let stats1 = run_sync_cycle(store.clone(), &config)
        .await
        .expect("sync run 1 should succeed");
    assert_eq!(stats1.added_or_updated, 1);

    let initial_gen = roster_gen(&db_file);
    let initial_events = count_roster_events(&db_file);
    assert_eq!(initial_gen, 1, "first sync must bump roster_gen once");
    assert_eq!(
        initial_events, 1,
        "first sync must record 1 roster event for enrolled tag"
    );

    let active_until_after_run1 = member_field(&db_file, "1", "active_until");

    // Simulate same-day second run: slightly older timestamp on member but same date
    // e.g. run 1 was earlier today, run 2 is right now
    // Or run 2 runs immediately after run 1
    let stats2 = run_sync_cycle(store.clone(), &config)
        .await
        .expect("sync run 2 should succeed");
    assert_eq!(stats2.added_or_updated, 1);

    let gen_after_run2 = roster_gen(&db_file);
    let events_after_run2 = count_roster_events(&db_file);
    assert_eq!(
        gen_after_run2, initial_gen,
        "second same-day sync must NOT bump roster_gen"
    );
    assert_eq!(
        events_after_run2, initial_events,
        "second same-day sync must produce ZERO new roster_events"
    );

    // Also test when old_active_until has a different time component on the same date:
    // set member active_until to 00:00:00 on the same date as run 1
    let date_prefix = &active_until_after_run1[..10];
    let same_date_different_time = format!("{date_prefix}T00:00:00Z");
    {
        let conn = db_conn(&db_file);
        conn.execute(
            "UPDATE members SET active_until = ?1 WHERE member_key = '1'",
            rusqlite::params![same_date_different_time],
        )
        .expect("update member active_until should succeed");
    }

    let stats3 = run_sync_cycle(store.clone(), &config)
        .await
        .expect("sync run 3 should succeed");
    assert_eq!(stats3.added_or_updated, 1);

    let gen_after_run3 = roster_gen(&db_file);
    let events_after_run3 = count_roster_events(&db_file);
    assert_eq!(
        gen_after_run3, initial_gen,
        "same-day sync with different time must NOT bump roster_gen"
    );
    assert_eq!(
        events_after_run3, initial_events,
        "same-day sync with different time must NOT record roster event"
    );

    // Verify DB column was rewritten to the fresh sliding active_until
    let active_until_after_run3 = member_field(&db_file, "1", "active_until");
    assert_ne!(
        active_until_after_run3, same_date_different_time,
        "DB active_until column must still be rewritten to fresh sliding expiry"
    );
}

#[tokio::test]
async fn test_sync_date_rollover_triggers_roster_bump_and_event() {
    let mock_server = MockServer::start().await;
    let config = test_config(mock_server.uri());
    let db_file = NamedTempFile::new().unwrap();
    let store = open_store(&db_file);

    seed_tag(&db_file, "04010203040506", "1", "active");

    Mock::given(method("GET"))
        .and(path("/api/v3/core/users/"))
        .and(query_param("groups_by_name", "status_current"))
        .and(query_param("page", "1"))
        .respond_with(
            ResponseTemplate::new(200).set_body_json(one_page(vec![user(1, "alice", "Alice")])),
        )
        .mount(&mock_server)
        .await;

    // Run 1: initial member creation
    run_sync_cycle(store.clone(), &config)
        .await
        .expect("sync run 1 should succeed");
    assert_eq!(roster_gen(&db_file), 1);
    assert_eq!(count_roster_events(&db_file), 1);

    // Simulate date rollover: prior active_until was yesterday or earlier date
    {
        let conn = db_conn(&db_file);
        conn.execute(
            "UPDATE members SET active_until = '2020-01-01T12:00:00Z' WHERE member_key = '1'",
            [],
        )
        .expect("update member active_until should succeed");
    }

    // Run 2: date rollover
    let stats2 = run_sync_cycle(store.clone(), &config)
        .await
        .expect("sync run 2 should succeed");
    assert_eq!(stats2.added_or_updated, 1);

    assert_eq!(
        roster_gen(&db_file),
        2,
        "date rollover must bump roster_gen by 1"
    );
    assert_eq!(
        count_roster_events(&db_file),
        2,
        "date rollover must record exactly one new roster event for the tag"
    );
}

// ---------------------------------------------------------------------------
// One-shot migration: username-keyed (pre-0.6.0) → pk-keyed member_key
// ---------------------------------------------------------------------------

/// Build a database exactly as 0.5.x leaves it: every member_key is the
/// Authentik username, no username column values, scheme marker absent (it
/// is derived on open and must read `username`).
fn legacy_db() -> (NamedTempFile, Arc<Mutex<Store>>) {
    let db_file = NamedTempFile::new().unwrap();
    // Apply the current schema once, then rewind to the pre-0.6.0 shape:
    // drop the marker and insert username-keyed rows without usernames.
    drop(open_store(&db_file));
    {
        let conn = db_conn(&db_file);
        conn.execute_batch(
            "DELETE FROM config WHERE key = 'member_key_scheme';
             INSERT INTO members (member_key, display_name, active_until, source, phone) VALUES
                ('alice', 'Alice A', '2026-02-01T00:00:00Z', 'authentik', '555-0100'),
                ('bob',   'Bob B',   '2026-02-01T00:00:00Z', 'authentik', NULL),
                ('ghost', 'Ghost',   '2026-02-01T00:00:00Z', 'authentik', NULL);
             INSERT INTO tags (uid, member_key, status, key_version, last_counter, enrolled_at, entry_gen) VALUES
                ('04010203040506', 'alice', 'active',   1, 9, '2026-01-01T00:00:00Z', 1),
                ('040a0b0c0d0e0f', 'alice', 'revoked',  1, 3, '2025-12-01T00:00:00Z', 1),
                ('04010203040507', 'bob',   'active',   1, 4, '2026-01-02T00:00:00Z', 1),
                ('04010203040508', 'ghost', 'active',   1, 1, '2026-01-03T00:00:00Z', 1);
             INSERT INTO jobs (job_id, uid, member_key, device_id, created_at, expires_at) VALUES
                ('job-1', '', 'alice', '*', '2026-01-01T00:00:00Z', '2099-01-01T00:00:00Z');
             INSERT INTO overrides (member_key, uid, kind, created_at) VALUES
                ('bob', NULL, 'ban', '2026-01-01T00:00:00Z');
             INSERT INTO audit_log (ts, device_id, uid, counter, decision, reason, member_key) VALUES
                ('2026-01-01T00:00:00Z', 'front_door', '04010203040506', 9, 'granted', '', 'alice'),
                ('2026-01-01T00:00:01Z', 'front_door', '04010203040507', 4, 'granted', '', 'bob');
             UPDATE config SET value = '7' WHERE key = 'roster_gen';",
        )
        .unwrap();
    }
    let store = open_store(&db_file);
    assert_eq!(
        store.lock().unwrap().member_key_scheme().as_deref(),
        Some("username"),
        "username-less authentik rows mark the database as pre-pk"
    );
    (db_file, store)
}

#[tokio::test]
async fn test_migrate_member_keys_to_pk_remaps_every_table_once() {
    let (db_file, store) = legacy_db();
    let mock_server = MockServer::start().await;
    let config = test_config(mock_server.uri());

    // The migration lists EVERY user (no group filter) so ex-members' tags
    // remap too; `ghost` has been deleted from Authentik and must not.
    Mock::given(method("GET"))
        .and(path("/api/v3/core/users/"))
        .and(query_param("page", "1"))
        .respond_with(ResponseTemplate::new(200).set_body_json(one_page(vec![
            user(10, "alice", "Alice A"),
            user(20, "bob", "Bob B"),
            user(30, "ex.member", "Ex Member"),
        ])))
        .expect(1)
        .mount(&mock_server)
        .await;

    let stats = migrate_member_keys_to_pk(store.clone(), &config)
        .await
        .expect("migration succeeds");
    let m = stats.migration;
    assert_eq!(stats.users_seen, 3);
    assert_eq!(m.members, 2, "alice + bob rows renamed; ghost has no pk");
    assert_eq!(m.tags, 3, "both alice tags + bob's");
    assert_eq!(m.jobs, 1);
    assert_eq!(m.overrides, 1);
    assert_eq!(m.audit_log, 2);
    assert_eq!(
        m.unmapped_members, 1,
        "ghost is left for the next sync to drop"
    );

    // members: pk-keyed with the username alongside; phone preserved.
    assert_eq!(member_keys(&db_file), vec!["10", "20", "ghost"]);
    assert_eq!(member_field(&db_file, "10", "username"), "alice");
    assert_eq!(member_field(&db_file, "10", "display_name"), "Alice A");
    assert_eq!(member_field(&db_file, "10", "phone"), "555-0100");
    assert_eq!(member_field(&db_file, "20", "username"), "bob");
    assert_eq!(member_field(&db_file, "ghost", "member_key"), "ghost");

    // tags
    let tags = member_keys_in(&db_file, "tags");
    assert_eq!(
        tags,
        vec![
            Some("10".into()),
            Some("10".into()),
            Some("20".into()),
            Some("ghost".into())
        ]
    );
    // jobs / overrides / audit
    assert_eq!(member_keys_in(&db_file, "jobs"), vec![Some("10".into())]);
    assert_eq!(
        member_keys_in(&db_file, "overrides"),
        vec![Some("20".into())]
    );
    assert_eq!(
        member_keys_in(&db_file, "audit_log"),
        vec![Some("10".into()), Some("20".into())]
    );

    // Marker flipped; untouched config survives; roster (uid-keyed) untouched.
    assert_eq!(
        config_value(&db_file, "member_key_scheme").as_deref(),
        Some("pk")
    );
    assert_eq!(config_value(&db_file, "roster_gen").as_deref(), Some("7"));
    assert!(store.lock().unwrap().member_keys_are_pk());

    // The remapped tag still decides the same way: alice is expired-by-date
    // but inside the grace window is irrelevant here — just prove the join
    // resolves to her row (not `expired_membership` from a broken join).
    let decision = store
        .lock()
        .unwrap()
        .effective_access("04010203040506", "2026-02-03T00:00:00Z")
        .unwrap();
    assert_eq!(
        decision,
        access_control_verifier::store::AccessDecision::Granted
    );
    // ghost (deleted user) keeps its stale row and still reads as a known
    // member until the sync removes the row.
    let ghost = store
        .lock()
        .unwrap()
        .effective_access("04010203040508", "2026-02-03T00:00:00Z")
        .unwrap();
    assert_eq!(
        ghost,
        access_control_verifier::store::AccessDecision::Granted
    );

    // Idempotent: a second run does not touch Authentik (the mock above
    // allows exactly one call) and changes nothing.
    let again = migrate_member_keys_to_pk(store.clone(), &config)
        .await
        .expect("second run is a no-op");
    assert_eq!(
        again.migration,
        access_control_verifier::store::MemberKeyMigration::default()
    );
    assert_eq!(member_keys(&db_file), vec!["10", "20", "ghost"]);
}

#[tokio::test]
async fn test_migrate_member_keys_failure_leaves_database_untouched() {
    let (db_file, store) = legacy_db();
    let config = test_config("http://127.0.0.1:1".to_string());

    let result = migrate_member_keys_to_pk(store.clone(), &config).await;
    assert!(result.is_err(), "unreachable Authentik fails the migration");

    assert_eq!(member_keys(&db_file), vec!["alice", "bob", "ghost"]);
    assert_eq!(
        config_value(&db_file, "member_key_scheme").as_deref(),
        Some("username")
    );
    assert!(!store.lock().unwrap().member_keys_are_pk());
}

#[tokio::test]
async fn test_fresh_database_starts_on_pk_scheme() {
    let db_file = NamedTempFile::new().unwrap();
    let store = open_store(&db_file);
    assert_eq!(
        store.lock().unwrap().member_key_scheme().as_deref(),
        Some("pk"),
        "no legacy rows → nothing to migrate"
    );
}

fn user_with_contact(pk: u64, username: &str, contact_id: &str) -> serde_json::Value {
    serde_json::json!({
        "pk": pk,
        "username": username,
        "name": username,
        "attributes": { "civicrm": { "contact_id": contact_id } }
    })
}

fn civi_response(values: serde_json::Value) -> serde_json::Value {
    // APIv4 wraps rows in {"error_code": 0, "values": [...]}
    serde_json::json!({ "error_code": 0, "values": values })
}

fn member_count(file: &NamedTempFile) -> i64 {
    let conn = db_conn(file);
    conn.query_row("SELECT COUNT(*) FROM members", [], |r| r.get(0))
        .unwrap()
}

fn latest_entry_flags(file: &NamedTempFile) -> u8 {
    use access_control_verifier::sync_projection::{RosterEntry, ROSTER_ENTRY_SIZE};
    let conn = db_conn(file);
    let blob: String = conn
        .query_row(
            "SELECT entry_blob FROM roster_events ORDER BY roster_gen DESC LIMIT 1",
            [],
            |r| r.get(0),
        )
        .unwrap();
    let bytes = hex::decode(blob).unwrap();
    let mut buf = [0u8; ROSTER_ENTRY_SIZE];
    buf.copy_from_slice(&bytes);
    RosterEntry::decode(&buf).flags
}

#[tokio::test]
async fn test_civi_end_date_drives_active_until() {
    let mock_server = MockServer::start().await;
    let config = test_config_with_civi(mock_server.uri());
    let db_file = NamedTempFile::new().unwrap();
    let store = open_store(&db_file);

    Mock::given(method("GET"))
        .and(path("/api/v3/core/users/"))
        .and(header("Authorization", "Bearer test-token-123"))
        .respond_with(
            ResponseTemplate::new(200)
                .set_body_json(one_page(vec![user_with_contact(1, "alice", "42")])),
        )
        .mount(&mock_server)
        .await;

    Mock::given(method("POST"))
        .and(path("/members/ajax/api4/Membership/get"))
        .respond_with(ResponseTemplate::new(200).set_body_json(civi_response(
            serde_json::json!([{ "contact_id": 42, "end_date": "2027-06-30" }]),
        )))
        .mount(&mock_server)
        .await;

    let stats: SyncStats = run_sync_cycle(store.clone(), &config)
        .await
        .expect("sync should succeed");
    assert_eq!(stats.added_or_updated, 1);
    assert_eq!(stats.lapsed, 0);

    // The real CiviCRM end date replaces the invented one (end of day UTC).
    assert_eq!(
        member_field(&db_file, "1", "active_until"),
        "2027-06-30T23:59:59Z"
    );
}

#[tokio::test]
async fn test_civi_lapsed_member_is_pruned_and_revoked() {
    use access_control_verifier::sync_projection::FLAG_REVOKED;

    let mock_server = MockServer::start().await;
    let config = test_config_with_civi(mock_server.uri());
    let db_file = NamedTempFile::new().unwrap();
    let store = open_store(&db_file);
    store
        .lock()
        .unwrap()
        .enroll_tag("04010203040506", "1", 1, "2026-12-15T00:00:00Z")
        .unwrap();

    let users_mock = Mock::given(method("GET"))
        .and(path("/api/v3/core/users/"))
        .respond_with(
            ResponseTemplate::new(200)
                .set_body_json(one_page(vec![user_with_contact(1, "alice", "42")])),
        )
        .up_to_n_times(u64::MAX);
    users_mock.mount(&mock_server).await;

    // Cycle 1: CiviCRM shows an admitted membership with an end date — the
    // member is admitted and trusts CiviCRM's date.
    Mock::given(method("POST"))
        .and(path("/members/ajax/api4/Membership/get"))
        .respond_with(
            ResponseTemplate::new(200).set_body_json(civi_response(serde_json::json!([
                { "contact_id": 42, "end_date": "2027-06-30" }
            ]))),
        )
        .up_to_n_times(1)
        .mount(&mock_server)
        .await;
    let stats1: SyncStats = run_sync_cycle(store.clone(), &config)
        .await
        .expect("first sync should succeed");
    assert_eq!(stats1.added_or_updated, 1);
    assert_eq!(stats1.lapsed, 0);
    assert_eq!(
        member_field(&db_file, "1", "active_until"),
        "2027-06-30T23:59:59Z"
    );

    // Cycle 2: the same contact now has no membership in an admitted status —
    // the person lapsed. The member row is pruned and the tag revoked.
    Mock::given(method("POST"))
        .and(path("/members/ajax/api4/Membership/get"))
        .respond_with(
            ResponseTemplate::new(200).set_body_json(civi_response(serde_json::json!([]))),
        )
        .mount(&mock_server)
        .await;
    let stats2: SyncStats = run_sync_cycle(store.clone(), &config)
        .await
        .expect("second sync should succeed");
    assert_eq!(stats2.added_or_updated, 0);
    assert_eq!(stats2.lapsed, 1);
    assert_eq!(stats2.removed, 1, "the lapsed member's row is pruned");

    assert_eq!(member_count(&db_file), 0);

    // The prune emits a revoked roster event so delta syncs carry it, and
    // the active tag's entry_gen was bumped.
    assert_eq!(latest_entry_flags(&db_file) & FLAG_REVOKED, FLAG_REVOKED);
    let gen: i64 = {
        let conn = db_conn(&db_file);
        conn.query_row(
            "SELECT entry_gen FROM tags WHERE uid = '04010203040506'",
            [],
            |r| r.get(0),
        )
        .unwrap()
    };
    assert_eq!(gen, 3, "bumped once by cycle 1 and once by the prune");
}

#[tokio::test]
async fn test_no_civi_config_keeps_invented_expiry() {
    let mock_server = MockServer::start().await;
    let config = test_config(mock_server.uri());
    let db_file = NamedTempFile::new().unwrap();
    let store = open_store(&db_file);

    Mock::given(method("GET"))
        .and(path("/api/v3/core/users/"))
        .respond_with(
            ResponseTemplate::new(200)
                .set_body_json(one_page(vec![user_with_contact(1, "alice", "42")])),
        )
        .mount(&mock_server)
        .await;

    let stats: SyncStats = run_sync_cycle(store.clone(), &config)
        .await
        .expect("sync should succeed");
    assert_eq!(stats.added_or_updated, 1);
    assert_eq!(stats.lapsed, 0);

    let expected = (chrono::Utc::now() + chrono::Duration::days(35))
        .format("%Y-%m-%dT%H:%M:%SZ")
        .to_string();
    assert_eq!(
        member_field(&db_file, "1", "active_until"),
        expected,
        "without CiviCRM the invented 35-day window stands"
    );
}

#[tokio::test]
async fn test_civi_grace_member_is_admitted_without_end_date() {
    // A Grace membership's end_date is the already-passed date that put the
    // member into grace (ACH payers sit here while the payment processes).
    // CiviCRM keeps them admitted through its own grace window and the sync
    // bounds that hourly by status — so a Grace-only contact is admitted on
    // the invented window, never denied on the stale date.
    let mock_server = MockServer::start().await;
    let config = test_config_with_civi(mock_server.uri());
    let db_file = NamedTempFile::new().unwrap();
    let store = open_store(&db_file);

    Mock::given(method("GET"))
        .and(path("/api/v3/core/users/"))
        .respond_with(
            ResponseTemplate::new(200)
                .set_body_json(one_page(vec![user_with_contact(1, "kimberly", "89")])),
        )
        .mount(&mock_server)
        .await;

    Mock::given(method("POST"))
        .and(path("/members/ajax/api4/Membership/get"))
        .respond_with(
            ResponseTemplate::new(200).set_body_json(civi_response(serde_json::json!([{
                "contact_id": 89,
                "end_date": "2026-12-13",
                "status_id:name": "Grace"
            }]))),
        )
        .mount(&mock_server)
        .await;

    let stats: SyncStats = run_sync_cycle(store.clone(), &config)
        .await
        .expect("sync should succeed");
    assert_eq!(stats.added_or_updated, 1);
    assert_eq!(stats.lapsed, 0, "a Grace member is not lapsed");

    let expected = (chrono::Utc::now() + chrono::Duration::days(35))
        .format("%Y-%m-%dT%H:%M:%SZ")
        .to_string();
    assert_eq!(
        member_field(&db_file, "1", "active_until"),
        expected,
        "Grace falls back to the invented window, bounded hourly by status"
    );
}

#[tokio::test]
async fn test_civi_mixed_grace_and_current_uses_current_end_date() {
    let mock_server = MockServer::start().await;
    let config = test_config_with_civi(mock_server.uri());
    let db_file = NamedTempFile::new().unwrap();
    let store = open_store(&db_file);

    Mock::given(method("GET"))
        .and(path("/api/v3/core/users/"))
        .respond_with(
            ResponseTemplate::new(200)
                .set_body_json(one_page(vec![user_with_contact(1, "alice", "42")])),
        )
        .mount(&mock_server)
        .await;

    Mock::given(method("POST"))
        .and(path("/members/ajax/api4/Membership/get"))
        .respond_with(
            ResponseTemplate::new(200).set_body_json(civi_response(serde_json::json!([
                { "contact_id": 42, "end_date": "2026-12-13", "status_id:name": "Grace" },
                { "contact_id": 42, "end_date": "2027-06-30", "status_id:name": "Current" }
            ]))),
        )
        .mount(&mock_server)
        .await;

    let stats: SyncStats = run_sync_cycle(store.clone(), &config)
        .await
        .expect("sync should succeed");
    assert_eq!(stats.added_or_updated, 1);

    assert_eq!(
        member_field(&db_file, "1", "active_until"),
        "2027-06-30T23:59:59Z",
        "the Current membership's end date wins over the Grace row"
    );
}
