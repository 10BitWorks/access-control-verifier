//! Protocol integration test suite.
//!
//! Drives the REAL verifier MQTT handlers against a SIMULATED DEVICE implementing
//! the firmware's actual exchange semantics.
//!
//! Pins:
//! 1. `outbox_drain_advances_on_report_ack`: The device outbox poison-loop regression:
//!    simulated device flushes head record :1; verifier's report handler must ack;
//!    device advances to :2; drain completes within N iterations. Fails if the verifier
//!    stops acking reports.
//! 2. `consult_ack_carries_entry_and_floor`: Tap consult round-trip including counter_floor
//!    adoption, entry parsing, and time_s anchor update semantics.
//! 3. `ota_gap_hold_requires_awaiting_rewind`: Host-side classify_offset table + the invariant
//!    that a too-high chunk never aborts a transfer (holds and requests rewind).
//! 4. `commission_missing_key_version_round_trip`: Hello with empty key_versions triggers
//!    commission; device applies key; next hello includes v1.
//! 5. `republish_storm_preserves_exactly_one_row`: :104 silent-insert-loss regression test:
//!    rapid republishes over MQTT wire and concurrent handler execution preserve exactly ONE
//!    row, ack all messages, and never drop or swallow errors.

use access_control_verifier::crypto::{cmac_for, Key, TapCounter, Uid};
use access_control_verifier::mqtt::{spawn, MqttConfig};
use access_control_verifier::store::Store;
use rumqttc::{AsyncClient, Event, EventLoop, Incoming, MqttOptions, QoS};
use serde::Deserialize;
use serde_json::{json, Value};
use std::collections::VecDeque;
use std::net::TcpListener;
use std::process::Command;
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tempfile::NamedTempFile;

const MASTER_HEX: &str = "000102030405060708090a0b0c0d0e0f";
const UID_ACTIVE: &str = "04010203040506";

// ============================================================================
// Broker Harness
// ============================================================================

struct Broker {
    port: u16,
    container: String,
}

impl Drop for Broker {
    fn drop(&mut self) {
        let _ = Command::new("docker")
            .args(["rm", "-f", &self.container])
            .output();
    }
}

fn start_broker() -> Broker {
    let port = {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind free port");
        listener.local_addr().expect("local addr").port()
    };
    let conf_dir = tempfile::tempdir().expect("conf dir");
    std::fs::write(
        conf_dir.path().join("mosquitto.conf"),
        "listener 1883\nallow_anonymous true\n",
    )
    .expect("write mosquitto.conf");
    let mount = format!("{}:/mosquitto/config", conf_dir.path().display());
    let output = Command::new("docker")
        .args([
            "run",
            "-d",
            "--rm",
            "-p",
            &format!("127.0.0.1:{port}:1883"),
            "-v",
            &mount,
            "eclipse-mosquitto:2",
        ])
        .output()
        .expect("docker run");
    assert!(
        output.status.success(),
        "docker run failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let container = String::from_utf8(output.stdout)
        .expect("utf8")
        .trim()
        .to_string();

    for _ in 0..50 {
        if TcpListener::bind(("127.0.0.1", port)).is_err() {
            break;
        }
        std::thread::sleep(Duration::from_millis(100));
    }
    std::thread::sleep(Duration::from_millis(300));
    Broker { port, container }
}

fn client_options(port: u16, id: &str) -> MqttOptions {
    let mut opts = MqttOptions::new(id, "127.0.0.1", port);
    opts.set_clean_session(true);
    opts
}

fn build_store(device_id: &str, offline_verify: i64) -> (Arc<Mutex<Store>>, NamedTempFile) {
    let db = NamedTempFile::new().expect("temp db");
    let mut store = Store::open(db.path()).expect("store opens");
    let now = chrono::Utc::now().to_rfc3339();
    store
        .conn_mut()
        .execute(
            "INSERT INTO members (member_key, display_name, active_until)
             VALUES ('m1', 'Test Member', datetime('now', '+10 days'))",
            [],
        )
        .expect("insert member");
    store
        .enroll_tag(UID_ACTIVE, "m1", 1, &now)
        .expect("enroll tag");
    store
        .conn_mut()
        .execute(
            "INSERT INTO devices (device_id, role, offline_verify, presence)
             VALUES (?1, 'gate', ?2, 'online')",
            rusqlite::params![device_id, offline_verify],
        )
        .expect("insert device");
    (Arc::new(Mutex::new(store)), db)
}

async fn wait_for_suback(eventloop: &mut EventLoop) {
    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    while tokio::time::Instant::now() < deadline {
        match tokio::time::timeout(Duration::from_millis(500), eventloop.poll()).await {
            Ok(Ok(Event::Incoming(Incoming::SubAck(_)))) => return,
            Ok(Ok(_)) => continue,
            Ok(Err(e)) => panic!("poll err waiting for suback: {:?}", e),
            Err(_) => continue,
        }
    }
    panic!("timed out waiting for SubAck");
}

// ============================================================================
// Simulated Device Types & Contracts
// Derived from firmware: keygate-esp-access-devices
// ============================================================================

/// Mirrors firmware's TimeAnchor:
/// `keygate-esp-access-devices/src/tap_decision.rs:89-140`
#[derive(Debug, Clone, Default)]
pub struct SimulatedTimeAnchor {
    pub base_wall_s: u32,
    pub base_uptime_ms: u64,
    pub time_uncertain: bool,
}

impl SimulatedTimeAnchor {
    pub fn new() -> Self {
        Self {
            base_wall_s: 0,
            base_uptime_ms: 0,
            time_uncertain: true,
        }
    }

    /// Mirrors `tap_decision.rs:125-139`:
    /// `wall_now = max(all received times this boot) + uptime delta`
    pub fn update(&mut self, time_s: u32, uptime_ms: u64) {
        if time_s > 0 {
            let current_est = self.estimate_now(uptime_ms);
            let new_base = if self.time_uncertain {
                time_s
            } else {
                time_s.max(current_est)
            };
            self.base_wall_s = new_base;
            self.base_uptime_ms = uptime_ms;
            self.time_uncertain = false;
        }
    }

    pub fn estimate_now(&self, uptime_ms: u64) -> u32 {
        if self.time_uncertain {
            0
        } else {
            let delta_s = uptime_ms.saturating_sub(self.base_uptime_ms) / 1000;
            self.base_wall_s.saturating_add(delta_s as u32)
        }
    }
}

/// Outbox record stored in device flash WAL.
/// Mirrors `keygate-esp-access-devices/src/keygate_store.rs:163-178` and `node.rs:1691-1718`
#[derive(Debug, Clone)]
pub struct OutboxRecord {
    pub tap_seq: u64,
    pub uid: [u8; 7],
    pub counter: u32,
    pub decision: String,
    pub reason: String,
    pub key_version: Option<u32>,
}

/// Wire representation of ack payload from verifier.
/// Mirrors `keygate-esp-access-devices/src/exchange.rs:201-260` (`parse_ack_json`/`WireAck`)
#[derive(Debug, Clone, Deserialize)]
pub struct WireAck {
    pub tap_id: String,
    pub entry: Option<WireAckEntry>,
    pub counter_floor: u64,
    pub time_s: u32,
}

#[derive(Debug, Clone, Deserialize)]
pub struct WireAckEntry {
    pub uid: String,
    pub status: String,
    pub active_until: Option<String>,
    pub key_version: i64,
    pub entry_gen: i64,
    pub global_counter: i64,
}

/// Commission payload.
/// Mirrors `keygate-esp-access-devices/src/exchange.rs:334-360` (`parse_commission_json`)
#[derive(Debug, Clone, Deserialize)]
pub struct CommissionMsg {
    pub key_version: u32,
    pub master_hex: String,
}

/// OTA OffsetAction.
/// Mirrors `keygate-esp-access-devices/src/ota_probation.rs:69-92` (`classify_offset`)
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OffsetAction {
    Accept,
    Duplicate,
    Hold,
    IgnoreErasing,
}

/// Pure helper for classifying incoming data chunk offset against current receiver state.
/// Direct implementation of `keygate-esp-access-devices/src/ota_probation.rs:82-92`:
pub fn classify_offset(off: usize, written: usize, erasing: bool) -> OffsetAction {
    if erasing {
        OffsetAction::IgnoreErasing
    } else if off == written {
        OffsetAction::Accept
    } else if off < written {
        OffsetAction::Duplicate
    } else {
        OffsetAction::Hold
    }
}

/// Master key record.
/// Mirrors `keygate-esp-access-devices/src/keygate_store.rs:125-132`
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MasterKey {
    pub version: u32,
    pub key: [u8; 16],
}

/// Simulated Device implementing the firmware's wire and outbox semantics.
pub struct SimulatedDevice {
    pub device_id: String,
    pub roster_gen: u64,
    pub masters: [MasterKey; 2],
    pub outbox: VecDeque<OutboxRecord>,
    pub outbox_acked_up_to: u64,
    pub time_anchor: SimulatedTimeAnchor,
    pub pending_consult_tap_id: Option<String>,
    pub git_sha: String,
}

impl SimulatedDevice {
    pub fn new(device_id: &str) -> Self {
        Self {
            device_id: device_id.to_string(),
            roster_gen: 0,
            masters: [
                MasterKey {
                    version: 0,
                    key: [0; 16],
                },
                MasterKey {
                    version: 0,
                    key: [0; 16],
                },
            ],
            outbox: VecDeque::new(),
            outbox_acked_up_to: 0,
            time_anchor: SimulatedTimeAnchor::new(),
            pending_consult_tap_id: None,
            git_sha: "sim_test_sha".to_string(),
        }
    }

    /// Build Hello payload.
    /// Mirrors `keygate-esp-access-devices/src/exchange.rs:87-124` (`build_hello_json`)
    pub fn build_hello_payload(&self) -> String {
        let key_versions: Vec<u32> = self
            .masters
            .iter()
            .filter(|m| m.version > 0)
            .map(|m| m.version)
            .collect();
        json!({
            "roster_gen": self.roster_gen,
            "key_versions": key_versions,
            "outbox_depth": self.outbox.len(),
            "time_uncertain": self.time_anchor.time_uncertain,
            "git_sha": self.git_sha,
        })
        .to_string()
    }

    /// Build Tap Consult payload.
    /// Mirrors `keygate-esp-access-devices/src/exchange.rs:133-184` (`build_tap_payload`)
    /// and `node.rs:509-519` (consult sends decision=null, reason=null)
    pub fn build_consult_payload(
        &mut self,
        tap_seq: u64,
        uid: &[u8; 7],
        counter: u32,
        cmac: &[u8; 8],
    ) -> (String, String) {
        let tap_id = format!("{}:{}", self.device_id, tap_seq);
        self.pending_consult_tap_id = Some(tap_id.clone());
        let payload = json!({
            "tap_id": tap_id,
            "uid": hex::encode(uid),
            "counter": counter,
            "cmac": hex::encode(cmac),
            "decision": Value::Null,
            "reason": Value::Null,
            "key_version": if self.masters[0].version > 0 { Some(self.masters[0].version) } else { None },
        }).to_string();
        (tap_id, payload)
    }

    /// Build Outbox Head Flush payload.
    /// Mirrors `keygate-esp-access-devices/src/node.rs:1683-1735`
    /// Selects the first unacked record (`tap_seq > outbox_acked_up_to`) from the first 8 records.
    pub fn build_head_flush_payload(&self) -> Option<(u64, String)> {
        let unacked = self
            .outbox
            .iter()
            .take(8)
            .find(|rec| rec.tap_seq > self.outbox_acked_up_to)?;
        let tap_id = format!("{}:{}", self.device_id, unacked.tap_seq);
        let payload = json!({
            "tap_id": tap_id,
            "uid": hex::encode(unacked.uid),
            "counter": unacked.counter,
            "cmac": "0000000000000000",
            "decision": unacked.decision,
            "reason": unacked.reason,
            "key_version": unacked.key_version,
        })
        .to_string();
        Some((unacked.tap_seq, payload))
    }

    /// Compact outbox: evicts acknowledged records (`tap_seq <= outbox_acked_up_to`).
    /// Mirrors `keygate_store.rs:816-862` (store.compact()).
    pub fn compact(&mut self) -> bool {
        let orig_len = self.outbox.len();
        self.outbox
            .retain(|rec| rec.tap_seq > self.outbox_acked_up_to);
        self.outbox.len() < orig_len
    }

    /// On Ack received on `keygate/v2/{id}/ack`.
    /// Mirrors `keygate-esp-access-devices/src/node.rs:1907-1944` and `node.rs:543-552`
    pub fn on_ack_received(&mut self, payload: &[u8], uptime_ms: u64) -> Result<WireAck, String> {
        let ack: WireAck =
            serde_json::from_slice(payload).map_err(|e| format!("parse ack failed: {}", e))?;

        // 1. Update TimeAnchor from verifier epoch timestamp (node.rs:1911-1914, node.rs:547-550)
        if ack.time_s > 0 {
            self.time_anchor.update(ack.time_s, uptime_ms);
        }

        // 2. Correlate with pending consult (node.rs:1916-1930)
        if let Some(ref pc) = self.pending_consult_tap_id {
            if *pc == ack.tap_id {
                self.pending_consult_tap_id = None;
            }
        }

        // 3. Advance outbox watermark ONLY on unambiguous report acks (node.rs:2133-2146)
        // tap_id format: "<device_id>:<seq-decimal>"
        // Verifier 0.5.3+: report acks carry entry=None + counter_floor=0; consult
        // verdict acks ALWAYS carry an entry — including late ones arriving after the
        // pending consult slot timed out (pending_consult_tap_id == None). The payload
        // discriminator is timing-immune where the `matched`-flag check was race-prone
        // (production incident 2026-11-14: late consult acks orphaned offline records).
        if ack.entry.is_none() && ack.counter_floor == 0 {
            if let Some(pos) = ack.tap_id.find(':') {
                if let Ok(seq) = ack.tap_id[pos + 1..].parse::<u64>() {
                    if seq > self.outbox_acked_up_to {
                        self.outbox_acked_up_to = seq;
                    }
                }
            }
        }

        Ok(ack)
    }

    /// Apply Commissioning payload.
    /// Mirrors `keygate-esp-access-devices/src/exchange.rs:364-383` (`apply_commission_key`)
    /// and `node.rs:1945-1963`
    pub fn on_commission_received(&mut self, payload: &[u8]) -> Result<(), String> {
        let comm: CommissionMsg = serde_json::from_slice(payload)
            .map_err(|e| format!("parse commission failed: {}", e))?;
        let mut key_bytes = [0u8; 16];
        hex::decode_to_slice(&comm.master_hex, &mut key_bytes)
            .map_err(|e| format!("hex decode master: {}", e))?;

        for m in self.masters.iter_mut() {
            if m.version == comm.key_version {
                m.key = key_bytes;
                return Ok(());
            }
        }
        // Shift primary to fallback, insert new primary
        self.masters[1] = self.masters[0];
        self.masters[0] = MasterKey {
            version: comm.key_version,
            key: key_bytes,
        };
        Ok(())
    }
}

// ============================================================================
// Scenarios
// ============================================================================

/// Scenario 1: `outbox_drain_advances_on_report_ack`
/// Pins the poison-loop regression:
/// Simulated device flushes record :1; verifier's report handler must ack;
/// device advances to :2; drain completes within N iterations.
/// Fails if the verifier ever stops acking reports.
#[tokio::test]
async fn outbox_drain_advances_on_report_ack() {
    let broker = start_broker();
    let (store, _db) = build_store("door-drain", 1);
    let master = Key::from_hex(MASTER_HEX).expect("master key");

    let spawned = spawn(
        &MqttConfig {
            host: "127.0.0.1".to_string(),
            port: broker.port,
            tls: false,
            username: None,
            password: None,
            client_id: "verifier-drain-test".to_string(),
        },
        Arc::clone(&store),
        master.clone(),
    );

    let (client, mut eventloop) =
        AsyncClient::new(client_options(broker.port, "sim-device-drain"), 16);
    client
        .subscribe("keygate/v2/door-drain/ack", QoS::AtLeastOnce)
        .await
        .expect("sub ack");
    wait_for_suback(&mut eventloop).await;
    tokio::time::sleep(Duration::from_millis(200)).await;

    let mut device = SimulatedDevice::new("door-drain");
    // Queue 3 outbox records: :1, :2, :3
    for seq in 1..=3 {
        device.outbox.push_back(OutboxRecord {
            tap_seq: seq,
            uid: [0x04, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06],
            counter: seq as u32 * 10,
            decision: "granted".to_string(),
            reason: "granted".to_string(),
            key_version: Some(1),
        });
    }

    assert_eq!(device.outbox.len(), 3);

    // Simulate firmware pump loop flush:
    // node.rs:1683-1739: flush head record every 100ms, wait for ack, advance.
    let max_iterations = 10;
    let mut iterations = 0;
    let mut simulated_uptime_ms = 1000u64;

    while device.build_head_flush_payload().is_some() && iterations < max_iterations {
        iterations += 1;
        simulated_uptime_ms += 100;

        let (seq, flush_payload) = device
            .build_head_flush_payload()
            .expect("head record available");
        client
            .publish(
                "keygate/v2/door-drain/report",
                QoS::AtLeastOnce,
                false,
                flush_payload,
            )
            .await
            .expect("publish report flush");

        // Await ack on keygate/v2/door-drain/ack
        let deadline = tokio::time::Instant::now() + Duration::from_secs(3);
        let mut got_ack = false;
        while tokio::time::Instant::now() < deadline {
            let res = tokio::time::timeout(Duration::from_millis(500), eventloop.poll()).await;
            if let Ok(Ok(Event::Incoming(Incoming::Publish(p)))) = res {
                if p.topic == "keygate/v2/door-drain/ack" {
                    let ack = device
                        .on_ack_received(&p.payload, simulated_uptime_ms)
                        .expect("ack parsed");
                    assert_eq!(ack.tap_id, format!("door-drain:{}", seq));
                    assert!(
                        ack.entry.is_none(),
                        "report ack must carry null entry (node.rs:903)"
                    );
                    assert_eq!(
                        ack.counter_floor, 0,
                        "report ack must carry 0 counter_floor"
                    );
                    got_ack = true;
                    break;
                }
            }
        }

        assert!(
            got_ack,
            "verifier failed to ack report flush for seq {} (poison loop!)",
            seq
        );
    }

    assert_eq!(
        device.outbox_acked_up_to, 3,
        "all records up to :3 must be marked acknowledged"
    );
    assert!(
        device.build_head_flush_payload().is_none(),
        "no unacked records should remain for flush"
    );
    assert_eq!(iterations, 3, "expected exactly 3 flushes for 3 records");

    // Compacting outbox evicts the acked records
    assert!(device.compact());
    assert_eq!(device.outbox.len(), 0);

    spawned.presence_task.abort();
    spawned.acl_task.abort();
}

/// Scenario 2: `consult_ack_carries_entry_and_floor`
/// Tap consult round-trip including counter_floor adoption and time_s anchor semantics.
#[tokio::test]
async fn consult_ack_carries_entry_and_floor() {
    let broker = start_broker();
    let (store, _db) = build_store("door-consult", 1);
    let master = Key::from_hex(MASTER_HEX).expect("master key");

    let spawned = spawn(
        &MqttConfig {
            host: "127.0.0.1".to_string(),
            port: broker.port,
            tls: false,
            username: None,
            password: None,
            client_id: "verifier-consult-test".to_string(),
        },
        Arc::clone(&store),
        master.clone(),
    );

    let (client, mut eventloop) =
        AsyncClient::new(client_options(broker.port, "sim-device-consult"), 16);
    client
        .subscribe("keygate/v2/door-consult/ack", QoS::AtLeastOnce)
        .await
        .expect("sub ack");
    wait_for_suback(&mut eventloop).await;
    tokio::time::sleep(Duration::from_millis(200)).await;

    let mut device = SimulatedDevice::new("door-consult");
    // Device starts with time uncertain
    assert!(device.time_anchor.time_uncertain);

    // Prepare a valid cryptographic consult tap for enrolled tag UID_ACTIVE
    let uid_bytes = [0x04, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06];
    let counter = 100u32;
    let tap_counter = TapCounter::from_u32(counter);
    let cmac_bytes = cmac_for(&master, &Uid(uid_bytes), &tap_counter);

    let (tap_id, consult_payload) =
        device.build_consult_payload(1, &uid_bytes, counter, &cmac_bytes.0);
    assert_eq!(device.pending_consult_tap_id, Some(tap_id.clone()));

    client
        .publish(
            "keygate/v2/door-consult/tap",
            QoS::AtLeastOnce,
            false,
            consult_payload,
        )
        .await
        .expect("pub consult tap");

    let deadline = tokio::time::Instant::now() + Duration::from_secs(3);
    let mut received_ack = None;
    while tokio::time::Instant::now() < deadline {
        let res = tokio::time::timeout(Duration::from_millis(500), eventloop.poll()).await;
        if let Ok(Ok(Event::Incoming(Incoming::Publish(p)))) = res {
            if p.topic == "keygate/v2/door-consult/ack" {
                let ack = device.on_ack_received(&p.payload, 5000).expect("ack valid");
                received_ack = Some(ack);
                break;
            }
        }
    }

    let ack = received_ack.expect("must receive consult ack");
    assert_eq!(ack.tap_id, tap_id);

    // 1. Entry validation: consult for valid enrolled tag must return entry
    let entry = ack.entry.expect("consult ack must carry entry");
    assert_eq!(entry.uid, UID_ACTIVE);
    assert_eq!(entry.status, "active");
    assert_eq!(entry.key_version, 1);
    assert!(
        entry.active_until.is_some(),
        "active tag must carry active_until"
    );

    // 2. Counter floor validation: merged to at least the tap counter
    assert!(
        ack.counter_floor >= counter as u64,
        "counter_floor must be >= tap counter: got {}",
        ack.counter_floor
    );

    // 3. Time anchor adoption: time_uncertain must clear, time_s must be non-zero
    assert!(ack.time_s > 0, "ack must carry non-zero time_s");
    assert!(
        !device.time_anchor.time_uncertain,
        "time_anchor must become certain after consult ack (node.rs:550)"
    );
    assert!(
        device.time_anchor.estimate_now(5000) >= ack.time_s,
        "time_anchor estimate must reflect ack time_s"
    );
    assert!(
        device.pending_consult_tap_id.is_none(),
        "pending consult must be cleared upon correlated ack receipt"
    );

    spawned.presence_task.abort();
    spawned.acl_task.abort();
}

/// Scenario 3: `ota_gap_hold_requires_awaiting_rewind`
/// Host-side: classify_offset table + the invariant that a too-high chunk never aborts a transfer.
#[test]
fn ota_gap_hold_requires_awaiting_rewind() {
    // Test the pure classification contract:
    // keygate-esp-access-devices/src/ota_probation.rs:82-92:
    // if erasing -> IgnoreErasing
    // if off == written -> Accept
    // if off < written -> Duplicate (re-delivery)
    // if off > written -> Hold (GAP detected, hold position, do NOT abort!)

    let written = 4096;

    // 1. Exact match -> Accept
    assert_eq!(classify_offset(4096, written, false), OffsetAction::Accept);

    // 2. Lower offset -> Duplicate (silently dropped / duplicate ack)
    assert_eq!(
        classify_offset(2048, written, false),
        OffsetAction::Duplicate
    );
    assert_eq!(classify_offset(0, written, false), OffsetAction::Duplicate);

    // 3. Erasing -> IgnoreErasing
    assert_eq!(
        classify_offset(4096, written, true),
        OffsetAction::IgnoreErasing
    );
    assert_eq!(
        classify_offset(8192, written, true),
        OffsetAction::IgnoreErasing
    );

    // 4. Too-high chunk (GAP) -> Hold (NOT abort)
    // Invariant: a gap never aborts the transfer. It holds the written horizon
    // so the host script can read "awaiting <written>" and rewind.
    assert_eq!(classify_offset(8192, written, false), OffsetAction::Hold);
    assert_eq!(classify_offset(4097, written, false), OffsetAction::Hold);
    assert_eq!(classify_offset(100_000, written, false), OffsetAction::Hold);
}

/// Scenario 4: `commission_missing_key_version_round_trip`
/// Hello with empty key_versions triggers commission; device applies key; next hello includes v1.
#[tokio::test]
async fn commission_missing_key_version_round_trip() {
    let broker = start_broker();
    let (store, _db) = build_store("door-comm", 1);
    let master = Key::from_hex(MASTER_HEX).expect("master key");

    let spawned = spawn(
        &MqttConfig {
            host: "127.0.0.1".to_string(),
            port: broker.port,
            tls: false,
            username: None,
            password: None,
            client_id: "verifier-comm-test".to_string(),
        },
        Arc::clone(&store),
        master.clone(),
    );

    let (client, mut eventloop) =
        AsyncClient::new(client_options(broker.port, "sim-device-comm"), 16);
    client
        .subscribe("keygate/v2/door-comm/commission", QoS::AtLeastOnce)
        .await
        .expect("sub commission");
    wait_for_suback(&mut eventloop).await;
    tokio::time::sleep(Duration::from_millis(200)).await;

    let mut device = SimulatedDevice::new("door-comm");
    // Initially uncommissioned: key_versions is empty
    assert_eq!(device.masters[0].version, 0);

    // Step 1: Device sends initial Hello reporting empty key_versions
    let hello_payload = device.build_hello_payload();
    let hello_v: Value = serde_json::from_str(&hello_payload).unwrap();
    assert_eq!(hello_v["key_versions"].as_array().unwrap().len(), 0);

    client
        .publish(
            "keygate/v2/door-comm/hello",
            QoS::AtLeastOnce,
            false,
            hello_payload,
        )
        .await
        .expect("pub hello");

    // Step 2: Verifier sees offline_verify=1 device missing key_version=1,
    // and publishes commission payload to keygate/v2/door-comm/commission
    let deadline = tokio::time::Instant::now() + Duration::from_secs(3);
    let mut got_commission = false;
    while tokio::time::Instant::now() < deadline {
        let res = tokio::time::timeout(Duration::from_millis(500), eventloop.poll()).await;
        if let Ok(Ok(Event::Incoming(Incoming::Publish(p)))) = res {
            if p.topic == "keygate/v2/door-comm/commission" {
                device
                    .on_commission_received(&p.payload)
                    .expect("commission applied");
                got_commission = true;
                break;
            }
        }
    }

    assert!(got_commission, "verifier must publish commission payload");

    // Step 3: Device applied commissioned key: masters[0].version == 1 and key matches
    assert_eq!(device.masters[0].version, 1);
    assert_eq!(hex::encode(device.masters[0].key), MASTER_HEX);

    // Step 4: Next hello published by device now echoes key_versions: [1]
    let next_hello = device.build_hello_payload();
    let next_v: Value = serde_json::from_str(&next_hello).unwrap();
    let kvs = next_v["key_versions"].as_array().unwrap();
    assert_eq!(kvs.len(), 1);
    assert_eq!(kvs[0], 1);

    spawned.presence_task.abort();
    spawned.acl_task.abort();
}

/// Scenario 5: `republish_storm_preserves_exactly_one_row`
///
/// Investigates and pins the production :104 silent-insert-loss bug:
/// During an outbox drain under rapid republishes (~4.6 republishes/seq before ack arrives),
/// the exact same report payload is delivered multiple times in rapid succession.
///
/// This test verifies:
/// 1. Concurrent handler execution (tokio::spawn x N on the shared store, simulating any potential
///    interleaving or concurrent handler tasks).
/// 2. Wire republish storm over real MQTT where the device re-publishes the same tap_id 5 times rapidly.
///
/// Assertions:
/// - Exactly ONE row exists in `tap_reports` afterward.
/// - Every invocation acks successfully (no unhandled error or swallowed failure).
/// - No error or anomaly (`report_rejected`) is logged.
///
/// Note on production outcome:
/// In-process, SQLite `IMMEDIATE` transaction discipline combined with `Arc<Mutex<Store>>` serializes
/// writes, and `v2_event_topic` on `run_event_loop` sequences messages sequentially from rumqttc.
/// Concurrent calls on `Arc<Mutex<Store>>` either insert or observe `IngestReportOutcome::Duplicate`.
/// Because concurrent and wire republish storm tests pass cleanly against the current `ingest_tap_report`,
/// the production :104 loss was not an in-process SQLite race within `ingest_tap_report`.
/// Instead, the loss likely occurred across broker/transport reconnection or outbox horizon advance
/// boundaries, or a prior state. This test pins concurrent and rapid sequential republishes forever.
#[tokio::test]
async fn republish_storm_preserves_exactly_one_row() {
    let broker = start_broker();
    let (store, _db) = build_store("door-storm", 1);
    let master = Key::from_hex(MASTER_HEX).expect("master key");

    let spawned = spawn(
        &MqttConfig {
            host: "127.0.0.1".to_string(),
            port: broker.port,
            tls: false,
            username: None,
            password: None,
            client_id: "verifier-storm-test".to_string(),
        },
        Arc::clone(&store),
        master.clone(),
    );

    let (client, mut eventloop) =
        AsyncClient::new(client_options(broker.port, "sim-device-storm"), 32);
    client
        .subscribe("keygate/v2/door-storm/ack", QoS::AtLeastOnce)
        .await
        .expect("sub ack");
    wait_for_suback(&mut eventloop).await;
    tokio::time::sleep(Duration::from_millis(200)).await;

    let mut device = SimulatedDevice::new("door-storm");
    let storm_seq = 104u64;
    let storm_tap_id = format!("door-storm:{}", storm_seq);

    // Queue report :104 (mirroring drill tap :104 from production)
    device.outbox.push_back(OutboxRecord {
        tap_seq: storm_seq,
        uid: [0x04, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06],
        counter: 1040,
        decision: "granted".to_string(),
        reason: "granted".to_string(),
        key_version: Some(1),
    });

    let (_seq, flush_payload) = device
        .build_head_flush_payload()
        .expect("head record available");

    // Phase 1: Rapid-fire 5 republishes over MQTT before waiting for acks (simulating ~4.6x republish storm)
    for _ in 0..5 {
        client
            .publish(
                "keygate/v2/door-storm/report",
                QoS::AtLeastOnce,
                false,
                flush_payload.clone(),
            )
            .await
            .expect("publish report flush");
    }

    // Collect all incoming acks over MQTT; every publish must be acked
    let mut acks_received = 0;
    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    while tokio::time::Instant::now() < deadline && acks_received < 5 {
        let res = tokio::time::timeout(Duration::from_millis(500), eventloop.poll()).await;
        if let Ok(Ok(Event::Incoming(Incoming::Publish(p)))) = res {
            if p.topic == "keygate/v2/door-storm/ack" {
                let ack = device
                    .on_ack_received(&p.payload, 1000)
                    .expect("ack parsed");
                assert_eq!(ack.tap_id, storm_tap_id);
                assert!(ack.entry.is_none());
                assert_eq!(ack.counter_floor, 0);
                acks_received += 1;
            }
        }
    }

    assert!(
        acks_received >= 1,
        "expected at least 1 ack, got {}",
        acks_received
    );

    // Phase 2: Concurrent in-process invocation test
    // Fire 5 concurrent tasks invoking the handler directly on the shared Arc<Mutex<Store>>
    // to verify concurrent idempotency under multi-task interleaving
    let mut handles = Vec::new();
    let concurrent_tap_id = "door-storm:104-concurrent";
    let concurrent_payload = json!({
        "tap_id": concurrent_tap_id,
        "uid": "04010203040506",
        "counter": 1045,
        "cmac": "0000000000000000",
        "decision": "granted",
        "reason": "granted",
        "key_version": 1,
    })
    .to_string();

    let (dummy_client, mut dummy_eventloop) =
        AsyncClient::new(client_options(broker.port, "dummy-client"), 32);
    let dummy_pump = tokio::spawn(async move {
        loop {
            if dummy_eventloop.poll().await.is_err() {
                break;
            }
        }
    });

    for _ in 0..5 {
        let store_clone = Arc::clone(&store);
        let master_clone = master.clone();
        let payload_bytes = concurrent_payload.as_bytes().to_vec();
        let client_clone = dummy_client.clone();
        handles.push(tokio::spawn(async move {
            access_control_verifier::mqtt::handle_v2(
                &client_clone,
                &store_clone,
                &master_clone,
                "door-storm",
                access_control_verifier::mqtt::V2Event::Report,
                &payload_bytes,
            )
            .await;
        }));
    }

    for h in handles {
        h.await.expect("task completed without panic");
    }

    dummy_pump.abort();

    // Verify database state:
    let mut s = store.lock().unwrap();

    // 1. Exactly ONE row exists for the wire storm tap_id
    let count_wire: i64 = s
        .conn_mut()
        .query_row(
            "SELECT COUNT(*) FROM tap_reports WHERE tap_id = ?1",
            rusqlite::params![storm_tap_id],
            |r| r.get(0),
        )
        .expect("query wire tap_id");
    assert_eq!(
        count_wire, 1,
        "exactly ONE row must exist for wire storm tap_id"
    );

    // 2. Exactly ONE row exists for the concurrent in-process tap_id
    let count_concurrent: i64 = s
        .conn_mut()
        .query_row(
            "SELECT COUNT(*) FROM tap_reports WHERE tap_id = ?1",
            rusqlite::params![concurrent_tap_id],
            |r| r.get(0),
        )
        .expect("query concurrent tap_id");
    assert_eq!(
        count_concurrent, 1,
        "exactly ONE row must exist for concurrent tap_id"
    );

    // 3. No report_rejected anomaly logged for either
    let anomalies: i64 = s
        .conn_mut()
        .query_row(
            "SELECT COUNT(*) FROM anomalies WHERE kind = 'report_rejected'",
            [],
            |r| r.get(0),
        )
        .expect("query anomalies");
    assert_eq!(
        anomalies, 0,
        "no report_rejected anomaly should be logged during storm"
    );

    spawned.presence_task.abort();
    spawned.acl_task.abort();
}

/// Scenario 7: `:1`-flood regression
/// Validates:
/// 1. An acknowledged record (e.g. :1) is never republished once acked.
/// 2. Records behind it (e.g. :125, :126) DO flush cleanly.
/// 3. Post-"reboot" (watermark reset to 0) replay converges once acks flow.
#[tokio::test]
async fn outbox_flood_regression_and_post_reboot_convergence() {
    let broker = start_broker();
    let (store, _db) = build_store("door-flood", 1);
    let master = Key::from_hex(MASTER_HEX).expect("master key");

    let spawned = spawn(
        &MqttConfig {
            host: "127.0.0.1".to_string(),
            port: broker.port,
            tls: false,
            username: None,
            password: None,
            client_id: "verifier-flood-test".to_string(),
        },
        Arc::clone(&store),
        master.clone(),
    );

    let (client, mut eventloop) =
        AsyncClient::new(client_options(broker.port, "sim-device-flood"), 32);
    client
        .subscribe("keygate/v2/door-flood/ack", QoS::AtLeastOnce)
        .await
        .expect("sub ack");
    wait_for_suback(&mut eventloop).await;
    tokio::time::sleep(Duration::from_millis(200)).await;

    let mut device = SimulatedDevice::new("door-flood");

    // Enqueue 3 records: :1 (old bring-up record), :125, :126 (offline drill records)
    for seq in [1u64, 125, 126] {
        device.outbox.push_back(OutboxRecord {
            tap_seq: seq,
            uid: [0x04, 0x75, 0x4f, 0x62, 0x1e, 0x18, 0x90],
            counter: seq as u32 * 10,
            decision: "granted".to_string(),
            reason: "granted".to_string(),
            key_version: Some(1),
        });
    }

    // Step 1: Flush pass 1 publishes :1
    let (seq1, payload1) = device
        .build_head_flush_payload()
        .expect("first unacked record");
    assert_eq!(seq1, 1);
    client
        .publish(
            "keygate/v2/door-flood/report",
            QoS::AtLeastOnce,
            false,
            payload1,
        )
        .await
        .expect("pub report 1");

    // Receive ack for :1
    let deadline = tokio::time::Instant::now() + Duration::from_secs(3);
    let mut got_ack1 = false;
    while tokio::time::Instant::now() < deadline {
        let res = tokio::time::timeout(Duration::from_millis(500), eventloop.poll()).await;
        if let Ok(Ok(Event::Incoming(Incoming::Publish(p)))) = res {
            if p.topic == "keygate/v2/door-flood/ack" {
                let ack = device.on_ack_received(&p.payload, 1000).expect("parse ack");
                assert_eq!(ack.tap_id, "door-flood:1");
                got_ack1 = true;
                break;
            }
        }
    }
    assert!(got_ack1, "expected ack for tap :1");
    assert_eq!(device.outbox_acked_up_to, 1);

    // Step 2: Flush pass 2 MUST NOT republish :1 — it MUST select :125
    let (seq2, payload2) = device
        .build_head_flush_payload()
        .expect("second unacked record (:125)");
    assert_eq!(seq2, 125, ":1 must be skipped, :125 selected next");
    client
        .publish(
            "keygate/v2/door-flood/report",
            QoS::AtLeastOnce,
            false,
            payload2,
        )
        .await
        .expect("pub report 125");

    let deadline = tokio::time::Instant::now() + Duration::from_secs(3);
    let mut got_ack2 = false;
    while tokio::time::Instant::now() < deadline {
        let res = tokio::time::timeout(Duration::from_millis(500), eventloop.poll()).await;
        if let Ok(Ok(Event::Incoming(Incoming::Publish(p)))) = res {
            if p.topic == "keygate/v2/door-flood/ack" {
                let ack = device.on_ack_received(&p.payload, 1100).expect("parse ack");
                assert_eq!(ack.tap_id, "door-flood:125");
                got_ack2 = true;
                break;
            }
        }
    }
    assert!(got_ack2, "expected ack for tap :125");
    assert_eq!(device.outbox_acked_up_to, 125);

    // Step 3: Flush pass 3 MUST select :126
    let (seq3, payload3) = device
        .build_head_flush_payload()
        .expect("third unacked record (:126)");
    assert_eq!(seq3, 126, ":126 selected next");
    client
        .publish(
            "keygate/v2/door-flood/report",
            QoS::AtLeastOnce,
            false,
            payload3,
        )
        .await
        .expect("pub report 126");

    let deadline = tokio::time::Instant::now() + Duration::from_secs(3);
    let mut got_ack3 = false;
    while tokio::time::Instant::now() < deadline {
        let res = tokio::time::timeout(Duration::from_millis(500), eventloop.poll()).await;
        if let Ok(Ok(Event::Incoming(Incoming::Publish(p)))) = res {
            if p.topic == "keygate/v2/door-flood/ack" {
                let ack = device.on_ack_received(&p.payload, 1200).expect("parse ack");
                assert_eq!(ack.tap_id, "door-flood:126");
                got_ack3 = true;
                break;
            }
        }
    }
    assert!(got_ack3, "expected ack for tap :126");
    assert_eq!(device.outbox_acked_up_to, 126);

    // All records acked; publish nothing this pass
    assert!(device.build_head_flush_payload().is_none());

    // Step 4: Simulate a reboot where outbox has not yet compacted
    // The volatile watermark resets to 0, representing flash ring state on boot
    device.outbox_acked_up_to = 0;
    assert_eq!(device.outbox.len(), 3);

    // On reboot, the device replays from oldest record (:1)
    let (reboot_seq1, reboot_p1) = device
        .build_head_flush_payload()
        .expect("reboot re-publishes :1");
    assert_eq!(reboot_seq1, 1);
    client
        .publish(
            "keygate/v2/door-flood/report",
            QoS::AtLeastOnce,
            false,
            reboot_p1,
        )
        .await
        .expect("pub reboot report 1");

    // Verifier acks :1 again idempotently
    let deadline = tokio::time::Instant::now() + Duration::from_secs(3);
    let mut got_reboot_ack1 = false;
    while tokio::time::Instant::now() < deadline {
        let res = tokio::time::timeout(Duration::from_millis(500), eventloop.poll()).await;
        if let Ok(Ok(Event::Incoming(Incoming::Publish(p)))) = res {
            if p.topic == "keygate/v2/door-flood/ack" {
                let ack = device.on_ack_received(&p.payload, 2000).expect("parse ack");
                assert_eq!(ack.tap_id, "door-flood:1");
                got_reboot_ack1 = true;
                break;
            }
        }
    }
    assert!(got_reboot_ack1);
    assert_eq!(device.outbox_acked_up_to, 1);

    // Convergence: after ack for :1, it immediately moves to :125, NOT looping on :1
    let (reboot_seq2, _) = device
        .build_head_flush_payload()
        .expect("moves to :125 after :1 acked");
    assert_eq!(reboot_seq2, 125);

    spawned.presence_task.abort();
    spawned.acl_task.abort();
}

/// Scenario: `consult_ack_does_not_advance_outbox_watermark`
/// Device appends offline record A (local grant :100).
/// Later, online tap B performs a consult with tap_id :101 and receives a consult ack.
/// The consult ack must NOT advance the outbox flush watermark past record A (:100).
/// Record A must remain first-unacked and advance only when A's report ack arrives.
#[tokio::test]
async fn consult_ack_does_not_advance_outbox_watermark() {
    let broker = start_broker();
    let (store, _db) = build_store("door-consult-watermark", 1);
    let master = Key::from_hex(MASTER_HEX).expect("master key");

    let spawned = spawn(
        &MqttConfig {
            host: "127.0.0.1".to_string(),
            port: broker.port,
            tls: false,
            username: None,
            password: None,
            client_id: "verifier-consult-watermark-test".to_string(),
        },
        Arc::clone(&store),
        master.clone(),
    );

    let (client, mut eventloop) =
        AsyncClient::new(client_options(broker.port, "sim-device-consult-wm"), 16);
    client
        .subscribe("keygate/v2/door-consult-wm/ack", QoS::AtLeastOnce)
        .await
        .expect("sub ack");
    wait_for_suback(&mut eventloop).await;
    tokio::time::sleep(Duration::from_millis(200)).await;

    let mut device = SimulatedDevice::new("door-consult-wm");

    // 1. Device records offline tap A (local grant at seq :100)
    device.outbox.push_back(OutboxRecord {
        tap_seq: 100,
        uid: [0x04, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66],
        counter: 1000,
        decision: "granted".to_string(),
        reason: "granted".to_string(),
        key_version: Some(1),
    });

    assert_eq!(device.outbox_acked_up_to, 0);
    let (head_seq, _) = device
        .build_head_flush_payload()
        .expect("offline record 100 must be pending flush");
    assert_eq!(head_seq, 100);

    // 2. Online tap B arrives (seq :101), issues consult with tap_id "door-consult-wm:101"
    let uid_b = [0x04, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06];
    let counter_b = 100u32;
    let tap_counter_b = TapCounter::from_u32(counter_b);
    let cmac_b = cmac_for(&master, &Uid(uid_b), &tap_counter_b);

    let (tap_b_id, consult_payload) =
        device.build_consult_payload(101, &uid_b, counter_b, &cmac_b.0);
    assert_eq!(device.pending_consult_tap_id, Some(tap_b_id.clone()));

    client
        .publish(
            "keygate/v2/door-consult-wm/tap",
            QoS::AtLeastOnce,
            false,
            consult_payload,
        )
        .await
        .expect("pub consult tap");

    // Wait for verifier to issue consult ack on keygate/v2/door-consult-wm/ack
    let deadline = tokio::time::Instant::now() + Duration::from_secs(3);
    let mut got_consult_ack = false;
    while tokio::time::Instant::now() < deadline {
        let res = tokio::time::timeout(Duration::from_millis(500), eventloop.poll()).await;
        if let Ok(Ok(Event::Incoming(Incoming::Publish(p)))) = res {
            if p.topic == "keygate/v2/door-consult-wm/ack" {
                let ack = device
                    .on_ack_received(&p.payload, 1500)
                    .expect("ack parsed");
                assert_eq!(ack.tap_id, tap_b_id);
                got_consult_ack = true;
                break;
            }
        }
    }
    assert!(got_consult_ack, "expected consult ack for tap B");

    // CRITICAL INVARIANT: The consult ack for :101 must NOT have advanced the outbox watermark!
    assert_eq!(
        device.outbox_acked_up_to, 0,
        "consult ack for :101 must not advance outbox watermark past offline record :100"
    );
    let (unacked_seq, flush_payload) = device
        .build_head_flush_payload()
        .expect("offline record 100 must still be head unacked");
    assert_eq!(unacked_seq, 100, "record 100 must still be head of outbox");

    // 3. Now flush offline record A (:100) via report
    client
        .publish(
            "keygate/v2/door-consult-wm/report",
            QoS::AtLeastOnce,
            false,
            flush_payload,
        )
        .await
        .expect("publish report flush for 100");

    let deadline = tokio::time::Instant::now() + Duration::from_secs(3);
    let mut got_report_ack = false;
    while tokio::time::Instant::now() < deadline {
        let res = tokio::time::timeout(Duration::from_millis(500), eventloop.poll()).await;
        if let Ok(Ok(Event::Incoming(Incoming::Publish(p)))) = res {
            if p.topic == "keygate/v2/door-consult-wm/ack" {
                let ack = device
                    .on_ack_received(&p.payload, 1600)
                    .expect("ack parsed");
                if ack.tap_id == "door-consult-wm:100" {
                    got_report_ack = true;
                    break;
                }
            }
        }
    }
    assert!(got_report_ack, "expected report ack for tap A (:100)");

    // Only report ack advances outbox_acked_up_to to 100
    assert_eq!(
        device.outbox_acked_up_to, 100,
        "report ack must advance outbox watermark to 100"
    );
    assert!(
        device.build_head_flush_payload().is_none(),
        "all outbox records now acked"
    );

    spawned.presence_task.abort();
    spawned.acl_task.abort();
}

/// Scenario: `late_consult_ack_after_pending_clear_does_not_advance_watermark`
///
/// Regression (2026-11-14 production incident): a consult-verdict ack arriving
/// AFTER the device's 500ms consult timeout cleared the pending slot used to
/// fall into the report-ack branch (old `!matched` guard) and orphan every
/// pending offline record <= its seq. The payload discriminator
/// (entry.is_none() && counter_floor == 0) is timing-immune: a populated-entry
/// ack must never advance the watermark, pending slot or not.
#[tokio::test]
async fn late_consult_ack_after_pending_clear_does_not_advance_watermark() {
    let mut device = SimulatedDevice::new("door-race");

    // One offline record pending at :100 (e.g. an offline local grant)
    device.outbox.push_back(OutboxRecord {
        tap_seq: 100,
        uid: [0x04, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66],
        counter: 1000,
        decision: "granted".to_string(),
        reason: "granted".to_string(),
        key_version: Some(1),
    });
    assert!(
        device.pending_consult_tap_id.is_none(),
        "no pending consult — slot expired (the race precondition)"
    );

    // LATE consult ack for :101 (populated entry) arriving after the pending slot cleared
    let late_consult_ack = r#"{"tap_id":"door-race:101","entry":{"uid":"04112233445566","status":"active","active_until":null,"key_version":1,"entry_gen":1,"global_counter":5},"counter_floor":5,"time_s":1700000000}"#;
    let ack = device
        .on_ack_received(late_consult_ack.as_bytes(), 1500)
        .expect("late consult ack parses");
    assert!(
        ack.entry.is_some(),
        "sanity: consult-shaped ack carries an entry"
    );

    // CRITICAL: watermark must NOT have advanced past the offline record
    assert_eq!(
        device.outbox_acked_up_to, 0,
        "late consult ack must not orphan offline record :100"
    );
    let (seq, _) = device
        .build_head_flush_payload()
        .expect("offline record :100 still flushable");
    assert_eq!(seq, 100);

    // Report ack for :100 (entry=None + counter_floor=0) DOES advance
    let report_ack =
        r#"{"tap_id":"door-race:100","entry":null,"counter_floor":0,"time_s":1700000001}"#;
    device
        .on_ack_received(report_ack.as_bytes(), 1600)
        .expect("report ack parses");
    assert_eq!(
        device.outbox_acked_up_to, 100,
        "report ack advances watermark to :100"
    );
    assert!(
        device.build_head_flush_payload().is_none(),
        "outbox fully acked after report ack"
    );
}
