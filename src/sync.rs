use super::store::Store;
use anyhow::{Context, Result};
use chrono::Utc;
use reqwest::Client;
use rusqlite::{params, OptionalExtension};
use serde::{Deserialize, Deserializer};
use std::collections::{HashMap, HashSet};
use std::sync::{Arc, Mutex};
use std::time::Duration;

/// Budget for one Authentik page fetch. The roster page is ~100 KB and this
/// service sits behind the shop's residential egress, where the VPS-to-shop
/// path drops to 10-25 KB/s for hours at a stretch (every hourly cycle over
/// 9 s on 2026-12-02, four timeouts on 2026-12-03). The budget covers the whole
/// exchange, so it must tolerate a slow transfer; a dead Authentik is still
/// caught quickly by the connect timeout below.
const REQUEST_TIMEOUT_SECS: u64 = 60;
const CONNECT_TIMEOUT_SECS: u64 = 10;
const DEFAULT_ACL_EXPIRY_DAYS: i64 = 35;
const MAX_PAGES: usize = 1000;
const DETAIL_MAX_CHARS: usize = 200;

#[derive(Debug, Clone)]
pub struct SyncConfig {
    pub authentik_url: String,
    pub authentik_token: String,
    pub authentik_group: String,
    pub sync_interval_minutes: u64,
}

impl SyncConfig {
    pub fn from_env() -> Result<Self> {
        let authentik_url = std::env::var("AUTHENTIK_URL").context("AUTHENTIK_URL must be set")?;
        let authentik_token =
            std::env::var("AUTHENTIK_TOKEN").context("AUTHENTIK_TOKEN must be set")?;
        let authentik_group =
            std::env::var("AUTHENTIK_GROUP").unwrap_or_else(|_| "status_current".to_string());
        let sync_interval_minutes = sync_interval_minutes_from_env()?;
        Ok(Self {
            authentik_url,
            authentik_token,
            authentik_group,
            sync_interval_minutes,
        })
    }

    /// True when the Authentik REST credentials are real (not the `dummy`
    /// placeholder used by offline/test deployments).
    pub fn is_enabled(&self) -> bool {
        !self.authentik_token.is_empty() && self.authentik_token != "dummy"
    }
}

#[derive(Debug)]
pub struct SyncStats {
    pub added_or_updated: usize,
    pub removed: usize,
}

/// Row counts from the one-shot username → pk remap plus how many users
/// Authentik knew about when it ran.
#[derive(Debug)]
pub struct MigrationStats {
    pub users_seen: usize,
    pub migration: super::store::MemberKeyMigration,
}

/// Accept Authentik's integer `pk` as well as a stringified one, and keep it
/// as the canonical decimal string every `member_key` column stores.
fn deserialize_pk<'de, D: Deserializer<'de>>(deserializer: D) -> Result<String, D::Error> {
    let raw = serde_json::Value::deserialize(deserializer)?;
    let pk = match raw {
        serde_json::Value::Number(n) => n
            .as_u64()
            .ok_or_else(|| serde::de::Error::custom("pk must be a non-negative integer"))?,
        serde_json::Value::String(s) => {
            s.trim().parse::<u64>().map_err(serde::de::Error::custom)?
        }
        other => return Err(serde::de::Error::custom(format!("unexpected pk: {other}"))),
    };
    Ok(pk.to_string())
}

#[derive(Deserialize, Debug)]
pub struct AuthentikUser {
    /// Authentik primary key, decimal string. The stable identity every
    /// member_key column holds (usernames can change; pk never does).
    #[serde(deserialize_with = "deserialize_pk")]
    pub pk: String,
    pub username: String,
    pub name: Option<String>,
    /// Raw authentik user attributes. The phone shown on the SUN tap landing
    /// page lives at `attributes.civicrm.phone` (written by the CiviCRM sync
    /// login policy); a bare `attributes.phone` is honored as a fallback.
    #[serde(default)]
    pub attributes: Option<serde_json::Value>,
}

/// Best-effort phone extraction from authentik user attributes.
fn phone_from_attributes(attributes: Option<&serde_json::Value>) -> Option<String> {
    let attrs = attributes?;
    let civicrm_phone = attrs
        .get("civicrm")
        .and_then(|c| c.get("phone"))
        .and_then(|p| p.as_str());
    let bare_phone = attrs.get("phone").and_then(|p| p.as_str());
    civicrm_phone
        .or(bare_phone)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
}

#[derive(Deserialize, Debug, Default)]
pub struct Pagination {
    #[serde(default)]
    pub next: Option<serde_json::Value>,
    #[serde(default)]
    pub total_pages: usize,
}

#[derive(Deserialize, Debug)]
pub struct AuthentikResponse {
    #[serde(default)]
    pub pagination: Pagination,
    #[serde(default)]
    pub results: Vec<AuthentikUser>,
}

pub async fn run_sync_cycle(store: Arc<Mutex<Store>>, config: &SyncConfig) -> Result<SyncStats> {
    let users = match fetch_group_users(config).await {
        Ok(users) => users,
        Err(err) => {
            // `{err:#}` prints the whole context chain; the outermost context
            // alone ("Authentik request failed") hides timeout-vs-refused-vs-5xx.
            tracing::warn!(error = format!("{err:#}"), "authentik sync fetch failed");
            record_failure(store, &err).await;
            return Err(err);
        }
    };
    match apply_users(store.clone(), users).await {
        Ok(stats) => Ok(stats),
        Err(err) => {
            tracing::warn!(error = format!("{err:#}"), "authentik sync apply failed");
            record_failure(store, &err).await;
            Err(err)
        }
    }
}

fn http_client() -> Result<Client> {
    Client::builder()
        .timeout(Duration::from_secs(REQUEST_TIMEOUT_SECS))
        .connect_timeout(Duration::from_secs(CONNECT_TIMEOUT_SECS))
        .build()
        .context("Failed to build HTTP client")
}

/// `SYNC_INTERVAL_MINUTES` from the environment, or the default when it is
/// unset or malformed. For callers that only need the cadence (the roster
/// health endpoint) and must not fail on a bad value.
pub fn sync_interval_minutes() -> u64 {
    sync_interval_minutes_from_env().unwrap_or(60)
}

fn sync_interval_minutes_from_env() -> Result<u64> {
    std::env::var("SYNC_INTERVAL_MINUTES")
        .unwrap_or_else(|_| "60".to_string())
        .parse::<u64>()
        .context("SYNC_INTERVAL_MINUTES must be a number")
}

/// Members of the configured Authentik group, every page.
async fn fetch_group_users(config: &SyncConfig) -> Result<Vec<AuthentikUser>> {
    fetch_users(
        config,
        &[("groups_by_name", config.authentik_group.clone())],
    )
    .await
}

/// Page through `/api/v3/core/users/` with `extra_query` filters applied.
/// An empty slice lists every user Authentik knows — what the pk migration
/// needs, since tags of ex-members must remap too.
pub async fn fetch_users(
    config: &SyncConfig,
    extra_query: &[(&str, String)],
) -> Result<Vec<AuthentikUser>> {
    let client = http_client()?;

    let base = config.authentik_url.trim_end_matches('/');
    let url = format!("{}/api/v3/core/users/", base);
    let mut users: Vec<AuthentikUser> = Vec::new();
    let mut page: usize = 1;

    loop {
        let page_str = page.to_string();
        let mut query: Vec<(&str, &str)> =
            extra_query.iter().map(|(k, v)| (*k, v.as_str())).collect();
        query.push(("page_size", "100"));
        query.push(("page", page_str.as_str()));

        let resp = client
            .get(&url)
            .query(&query)
            .header(
                "Authorization",
                format!("Bearer {}", config.authentik_token),
            )
            .send()
            .await
            .context("Authentik request failed")?;

        let status = resp.status();
        if !status.is_success() {
            anyhow::bail!("Authentik API returned status {status}");
        }

        let body: AuthentikResponse = resp
            .json()
            .await
            .context("Authentik response parse failed")?;
        users.extend(body.results);

        let has_next = match &body.pagination.next {
            Some(serde_json::Value::Number(n)) => n.as_u64().unwrap_or(0) > 0,
            Some(serde_json::Value::String(s)) => !s.is_empty() && s != "0",
            _ => false,
        };
        let has_more_pages = body.pagination.total_pages > 0 && page < body.pagination.total_pages;
        if !has_next && !has_more_pages {
            break;
        }
        page += 1;
        if page > MAX_PAGES {
            anyhow::bail!("Authentik pagination exceeded {MAX_PAGES} pages");
        }
    }

    Ok(users)
}

/// Resolve one user's `pk` from their username. Portal-login fallback for
/// an Authentik provider whose `sub_mode` is not `user_id`: the IdP is asked
/// directly, so a renamed user still resolves (Authentik knows the new
/// name). `None` when zero or several users match.
pub async fn lookup_user_pk_by_username(
    config: &SyncConfig,
    username: &str,
) -> Result<Option<String>> {
    let users = fetch_users(config, &[("username", username.to_string())]).await?;
    let mut matches = users
        .into_iter()
        .filter(|u| u.username == username)
        .map(|u| u.pk);
    let pk = matches.next();
    Ok(if matches.next().is_some() { None } else { pk })
}

async fn apply_users(store: Arc<Mutex<Store>>, users: Vec<AuthentikUser>) -> Result<SyncStats> {
    tokio::task::spawn_blocking(move || -> Result<SyncStats> {
        let mut guard = store
            .lock()
            .map_err(|_| anyhow::anyhow!("store mutex poisoned"))?;
        if !guard.member_keys_are_pk() {
            // Writing pk-keyed roster rows next to username-keyed tags would
            // make every tag look like an ex-member. The startup migration
            // must win the race; refuse here so the damage never lands.
            anyhow::bail!(
                "member_key scheme is still 'username'; refusing to apply a pk-keyed roster \
                 (restart the verifier so the startup migration can run)"
            );
        }
        let acl_expiry_days: i64 = match guard.get_config("acl_expiry_days") {
            Ok(Some(value)) => value.parse().unwrap_or(DEFAULT_ACL_EXPIRY_DAYS),
            _ => DEFAULT_ACL_EXPIRY_DAYS,
        };
        let now = Utc::now();
        let now_str = now.format("%Y-%m-%dT%H:%M:%SZ").to_string();
        let active_until = (now + chrono::Duration::days(acl_expiry_days))
            .format("%Y-%m-%dT%H:%M:%SZ")
            .to_string();

        let tx = guard
            .conn_mut()
            .transaction()
            .context("Failed to begin sync transaction")?;

        let mut added_or_updated = 0usize;
        let mut seen: HashSet<String> = HashSet::new();
        for user in &users {
            let display_name = match user.name.as_deref() {
                Some(name) if !name.is_empty() => name.to_string(),
                _ => user.username.clone(),
            };
            let phone = phone_from_attributes(user.attributes.as_ref());
            let member_key = user.pk.as_str();

            let old_active_until: Option<String> = tx
                .query_row(
                    "SELECT active_until FROM members WHERE member_key = ?1",
                    params![member_key],
                    |r| r.get(0),
                )
                .optional()
                .context("Failed to check member active_until")?;

            let active_until_changed = match old_active_until.as_deref() {
                Some(old) => {
                    let old_date = old.get(..10);
                    let new_date = active_until.get(..10);
                    old_date != new_date
                }
                None => true,
            };

            tx.execute(
                "INSERT INTO members (member_key, username, display_name, active_until, source, phone)
                 VALUES (?1, ?2, ?3, ?4, 'authentik', ?5)
                 ON CONFLICT(member_key) DO UPDATE SET
                   username = excluded.username,
                   display_name = excluded.display_name,
                   active_until = excluded.active_until,
                   source = 'authentik',
                   phone = COALESCE(excluded.phone, members.phone)",
                params![member_key, user.username, display_name, active_until, phone],
            )
            .context("Failed to upsert member")?;

            if active_until_changed {
                let mut tag_stmt = tx
                    .prepare("SELECT uid FROM tags WHERE member_key = ?1 AND status = 'active'")
                    .context("Failed to prepare tag query")?;
                let tag_uids: Vec<String> = tag_stmt
                    .query_map(params![member_key], |r| r.get(0))
                    .context("Failed to query tags for member")?
                    .collect::<Result<Vec<String>, _>>()
                    .context("Failed to collect tag uids")?;

                for uid in tag_uids {
                    tx.execute(
                        "UPDATE tags SET entry_gen = entry_gen + 1 WHERE uid = ?1",
                        params![uid],
                    )
                    .context("Failed to bump tag entry_gen")?;
                    crate::store::record_roster_event_for_tag_in_tx(&tx, &uid, &now_str)
                        .context("Failed to record roster event for updated member")?;
                }
            }

            seen.insert(member_key.to_string());
            added_or_updated += 1;
        }

        let mut to_delete: Vec<String> = Vec::new();
        {
            let mut stmt = tx
                .prepare("SELECT member_key FROM members WHERE source = 'authentik'")
                .context("Failed to prepare member query")?;
            let mut rows = stmt
                .query([])
                .context("Failed to query authentik members")?;
            while let Some(row) = rows.next().context("Failed to iterate members")? {
                let key: String = row.get(0).context("Failed to read member_key")?;
                if !seen.contains(&key) {
                    to_delete.push(key);
                }
            }
        }
        let mut removed = 0usize;
        for key in &to_delete {
            tx.execute(
                "DELETE FROM members WHERE member_key = ?1 AND source = 'authentik'",
                params![key],
            )
            .context("Failed to delete stale member")?;
            removed += 1;
        }

        tx.execute(
            "INSERT INTO sync_state (id, last_success, last_attempt, detail)
             VALUES (1, ?1, ?2, 'ok')
             ON CONFLICT(id) DO UPDATE SET
               last_success = excluded.last_success,
               last_attempt = excluded.last_attempt,
               detail = excluded.detail",
            params![now_str, now_str],
        )
        .context("Failed to update sync_state")?;
        tx.commit().context("Failed to commit sync transaction")?;

        Ok(SyncStats {
            added_or_updated,
            removed,
        })
    })
    .await
    .context("Sync write task failed")?
}

/// One-shot migration of a username-keyed database to pk-keyed
/// `member_key` values (pre-0.6.0 → 0.6.0). Asks Authentik for *every*
/// user — not just the membership group — so tags of ex-members remap too.
/// No-op once `config.member_key_scheme = 'pk'`.
pub async fn migrate_member_keys_to_pk(
    store: Arc<Mutex<Store>>,
    config: &SyncConfig,
) -> Result<MigrationStats> {
    let already_pk = store
        .lock()
        .map_err(|_| anyhow::anyhow!("store mutex poisoned"))?
        .member_keys_are_pk();
    if already_pk {
        return Ok(MigrationStats {
            users_seen: 0,
            migration: super::store::MemberKeyMigration::default(),
        });
    }

    let users = fetch_users(config, &[]).await?;
    let mut username_to_pk: HashMap<String, String> = HashMap::with_capacity(users.len());
    for user in &users {
        // Two users can't share a username in Authentik; if the API ever
        // disagrees, the first wins and the row is left alone rather than
        // mis-linked.
        username_to_pk
            .entry(user.username.clone())
            .or_insert_with(|| user.pk.clone());
    }
    let users_seen = username_to_pk.len();

    let migration =
        tokio::task::spawn_blocking(move || -> Result<super::store::MemberKeyMigration> {
            let mut guard = store
                .lock()
                .map_err(|_| anyhow::anyhow!("store mutex poisoned"))?;
            guard
                .remap_member_keys_to_pk(&username_to_pk)
                .context("member_key remap failed")
        })
        .await
        .context("member_key migration task failed")??;

    Ok(MigrationStats {
        users_seen,
        migration,
    })
}

async fn record_failure(store: Arc<Mutex<Store>>, err: &anyhow::Error) {
    let mut detail = err.to_string();
    if detail.chars().count() > DETAIL_MAX_CHARS {
        detail = detail.chars().take(DETAIL_MAX_CHARS).collect();
    }
    let _ = tokio::task::spawn_blocking(move || {
        let mut guard = match store.lock() {
            Ok(guard) => guard,
            Err(_) => return,
        };
        let now_str = Utc::now().format("%Y-%m-%dT%H:%M:%SZ").to_string();
        let _ = guard.conn_mut().execute(
            "INSERT INTO sync_state (id, last_success, last_attempt, detail)
             VALUES (1, NULL, ?1, ?2)
             ON CONFLICT(id) DO UPDATE SET
               last_attempt = excluded.last_attempt,
               detail = excluded.detail",
            params![now_str, detail],
        );
    })
    .await;
}

pub fn spawn_worker(store: Arc<Mutex<Store>>, config: SyncConfig) {
    tokio::spawn(async move {
        let mut interval =
            tokio::time::interval(Duration::from_secs(config.sync_interval_minutes * 60));
        loop {
            interval.tick().await;
            if let Err(err) = run_sync_cycle(store.clone(), &config).await {
                tracing::warn!(error = format!("{err:#}"), "authentik sync cycle failed");
            }
        }
    });
}
