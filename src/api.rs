//! Shared application state and the access-decision reason vocabulary.
//!
//! The v1 HTTP auth endpoint this module once hosted (`/v1/auth`, fed by the
//! EMQX rule engine) was removed on 2026-12-15: door taps travel over the
//! MQTT `keygate/v2/#` protocol only. What remains here is the state every
//! router shares and the reason vocabulary the wire contract still carries.

use crate::crypto::Key;
use std::sync::{Arc, Mutex};

/// Access-decision reason vocabulary. Mirrored by the readers' firmware
/// (`tests/cross_repo_parity.rs` pins the two sides together).
pub mod reasons {
    pub const UNKNOWN_TAG: &str = "unknown_tag";
    pub const COUNTER_REPLAY: &str = "counter_replay";
    pub const COUNTER_SATURATED: &str = "counter_saturated";
    pub const EXPIRED: &str = "expired";
    pub const INACTIVE: &str = "inactive";
    pub const OVERRIDDEN: &str = "overridden";
    pub const CMAC_FAIL: &str = "cmac_fail";
    pub const UNCOMMISSIONED: &str = "uncommissioned";
    pub const POLICY_DENIED: &str = "policy_denied";
    pub const GRANTED: &str = "granted";

    pub const ALL: &[&str] = &[
        UNKNOWN_TAG,
        COUNTER_REPLAY,
        COUNTER_SATURATED,
        EXPIRED,
        INACTIVE,
        OVERRIDDEN,
        CMAC_FAIL,
        UNCOMMISSIONED,
        POLICY_DENIED,
        GRANTED,
    ];
}

/// Publishes a grant/deny to a reader's `access/{id}/cmd` topic. The admin
/// door-override uses this to pulse the latch without a tap.
pub trait DecisionSink: Send + Sync {
    fn publish_cmd(&self, reader: &str, grant: bool, reason: &str);
}

pub struct NoopSink;

impl DecisionSink for NoopSink {
    fn publish_cmd(&self, _reader: &str, _grant: bool, _reason: &str) {}
}

#[derive(Clone)]
pub struct AppState {
    pub store: Arc<Mutex<crate::store::Store>>,
    pub master: Key,
    pub sink: Arc<dyn DecisionSink>,
    /// Provisioning job publisher (T6): lets the admin UI arm writer jobs
    /// over MQTT.
    pub jobs: Arc<dyn crate::writer::JobPublisher>,
}
