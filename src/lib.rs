pub mod admin;
pub mod api;
pub mod crypto;
pub mod mqtt;
pub mod portal;
pub mod store;
pub mod sync;
pub mod sync_projection;
pub mod writer;

use axum::{
    extract::State,
    http::StatusCode,
    response::{IntoResponse, Response},
    routing::get,
    Json, Router,
};
use chrono::{DateTime, Utc};
use serde_json::json;

/// A roster counts as stale once the last successful Authentik sync is this
/// many sync intervals old (3 x 60 min with the default cadence). One or two
/// failed cycles stay under the radar; a sync that has been failing all
/// morning pages.
const ROSTER_STALE_INTERVALS: u64 = 3;

/// Assemble the HTTP router. `writer` mounts the card-writer provisioning API
/// (`/v1/jobs`, `/v1/job/{id}/done`) when present; tests and MQTT-only
/// deployments may pass `None`.
pub fn app(state: api::AppState, writer: Option<Router>) -> Router {
    let mut router = Router::new()
        .route("/healthz", get(|| async { "ok" }))
        .merge(
            Router::new()
                .route("/healthz/roster", get(roster_health))
                .with_state(state.clone()),
        )
        .merge(api::router(state.clone()))
        .merge(admin::router(state.clone()))
        .merge(portal::router(state));
    if let Some(writer) = writer {
        router = router.merge(writer);
    }
    router
}

/// Roster freshness for monitors, deliberately separate from `/healthz`: the
/// Docker HEALTHCHECK exits non-zero on anything but 2xx, and a stale roster
/// must not look like a dead process while the door is still validating from
/// the cached roster. 200 while fresh, 503 once a cycle has failed and nothing
/// has succeeded since within the budget.
async fn roster_health(State(state): State<api::AppState>) -> Response {
    let info = {
        let store = state.store.lock().expect("store lock poisoned");
        store.sync_state()
    };
    match info {
        Ok(info) => {
            roster_status(info.as_ref(), sync::sync_interval_minutes(), Utc::now()).into_response()
        }
        Err(e) => RosterResponse::error(e.to_string()).into_response(),
    }
}

#[derive(Debug)]
struct RosterResponse {
    status: StatusCode,
    body: serde_json::Value,
}

impl RosterResponse {
    fn error(msg: String) -> Self {
        Self {
            status: StatusCode::INTERNAL_SERVER_ERROR,
            body: json!({ "status": "error", "error": msg }),
        }
    }

    fn into_response(self) -> Response {
        (self.status, Json(self.body)).into_response()
    }
}

/// The roster-freshness rule on its own, so it can be unit-tested without a
/// store: `info` is the `sync_state` row (None when no cycle has ever run),
/// `interval_minutes` the sync cadence, `now` the clock.
fn roster_status(
    info: Option<&store::SyncStateInfo>,
    interval_minutes: u64,
    now: DateTime<Utc>,
) -> RosterResponse {
    let threshold_seconds = interval_minutes
        .saturating_mul(60)
        .saturating_mul(ROSTER_STALE_INTERVALS);
    let Some(info) = info else {
        // No sync_state row: no cycle has attempted yet (the worker runs one at
        // startup) or the Authentik sync is disabled. Nothing to alarm on.
        return RosterResponse {
            status: StatusCode::OK,
            body: json!({ "status": "pending", "threshold_seconds": threshold_seconds }),
        };
    };
    let age_seconds = |stamp: &str| {
        chrono::NaiveDateTime::parse_from_str(stamp, "%Y-%m-%dT%H:%M:%SZ")
            .ok()
            .map(|t| (now.naive_utc() - t).num_seconds().max(0))
    };
    match info.last_success.as_deref().and_then(age_seconds) {
        Some(age) if age <= threshold_seconds as i64 => RosterResponse {
            status: StatusCode::OK,
            body: json!({
                "status": "ok",
                "age_seconds": age,
                "last_success": info.last_success,
                "last_attempt": info.last_attempt,
                "threshold_seconds": threshold_seconds,
            }),
        },
        _ => RosterResponse {
            status: StatusCode::SERVICE_UNAVAILABLE,
            body: json!({
                "status": "stale",
                "last_success": info.last_success,
                "last_attempt": info.last_attempt,
                "detail": info.detail,
                "threshold_seconds": threshold_seconds,
            }),
        },
    }
}

#[cfg(test)]
mod roster_tests {
    use super::*;

    fn info(last_success: Option<&str>, last_attempt: Option<&str>) -> store::SyncStateInfo {
        store::SyncStateInfo {
            last_success: last_success.map(str::to_string),
            last_attempt: last_attempt.map(str::to_string),
            detail: None,
        }
    }

    fn now() -> DateTime<Utc> {
        chrono::NaiveDate::from_ymd_opt(2026, 12, 3)
            .unwrap()
            .and_hms_opt(16, 29, 26)
            .unwrap()
            .and_utc()
    }

    #[test]
    fn no_row_is_pending_not_stale() {
        let r = roster_status(None, 60, now());
        assert_eq!(r.status, StatusCode::OK);
        assert_eq!(r.body["status"], "pending");
    }

    #[test]
    fn fresh_success_is_ok_with_age() {
        let i = info(Some("2026-12-03T15:29:26Z"), Some("2026-12-03T15:29:26Z"));
        let r = roster_status(Some(&i), 60, now());
        assert_eq!(r.status, StatusCode::OK);
        assert_eq!(r.body["status"], "ok");
        assert_eq!(r.body["age_seconds"], 3600);
        assert_eq!(r.body["threshold_seconds"], 10800);
    }

    #[test]
    fn failed_cycles_since_last_success_go_stale_after_three_intervals() {
        // Last success 3 h ago, every cycle since has failed.
        let i = info(Some("2026-12-03T13:29:26Z"), Some("2026-12-03T16:29:26Z"));
        let r = roster_status(Some(&i), 60, now());
        assert_eq!(
            r.status,
            StatusCode::OK,
            "exactly at the threshold is still fresh"
        );

        let i = info(Some("2026-12-03T13:29:25Z"), Some("2026-12-03T16:29:26Z"));
        let r = roster_status(Some(&i), 60, now());
        assert_eq!(r.status, StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(r.body["status"], "stale");
        assert_eq!(r.body["last_attempt"], "2026-12-03T16:29:26Z");
    }

    #[test]
    fn attempts_without_any_success_are_stale() {
        let i = info(None, Some("2026-12-03T16:29:26Z"));
        let r = roster_status(Some(&i), 60, now());
        assert_eq!(r.status, StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(r.body["status"], "stale");
    }

    #[test]
    fn unparseable_success_stamp_is_stale_not_ok() {
        let i = info(Some("yesterday"), None);
        let r = roster_status(Some(&i), 60, now());
        assert_eq!(r.status, StatusCode::SERVICE_UNAVAILABLE);
    }

    #[test]
    fn interval_scales_the_budget() {
        let i = info(Some("2026-12-03T15:29:26Z"), None);
        let r = roster_status(Some(&i), 10, now());
        assert_eq!(
            r.status,
            StatusCode::SERVICE_UNAVAILABLE,
            "1 h old is stale on a 10 min cadence"
        );
        assert_eq!(r.body["threshold_seconds"], 1800);
    }
}
