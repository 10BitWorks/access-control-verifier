//! Cross-repo parity test suite (Plan S0 / Checkbox 13).
//!
//! Validates:
//! 1. SUN crypto parity against keygate-esp-access-devices (SV1 diversification, SV2 session MAC,
//!    uppercase ASCII mirror input, truncated 8-byte CMAC).
//! 2. 20-byte RosterEntry binary layout parity.
//! 3. Reason vocabulary parity (Plan D2 10 normative strings).
//! 4. Full chunk-level sync wire codec vectors (unified 0-based).

use access_control_verifier::api::reasons;
use access_control_verifier::crypto::{
    cmac_for, diversify, session_mac_key, verify_sun, Key, SunCmac, TagKey, TapCounter, Uid,
};
use access_control_verifier::sync_projection::{
    crc32_ieee, RosterEntry, SyncChunk, HEADER_SIZE, ROSTER_ENTRY_SIZE, TRAILER_SIZE,
};

/// Master key shared across both repos for golden vector testing.
pub const TEST_MASTER_HEX: &str = "000102030405060708090a0b0c0d0e0f";

/// Tuple: (master_hex, uid_hex, counter, session_hex, cmac_hex)
pub const SHARED_SUN_CRYPTO_VECTORS: &[(&str, &str, u32, &str, &str)] = &[
    // Vector set 1: existing golden UID 046522cabc5d80
    (
        TEST_MASTER_HEX,
        "046522cabc5d80",
        1,
        "c30319ac9b924d5d42f1db871821e65b",
        "4be403ba3e9b7bd0",
    ),
    (
        TEST_MASTER_HEX,
        "046522cabc5d80",
        8,
        "08d4380c34f41ed6506c6362aa43b287",
        "c894c366c5802e34",
    ),
    (
        TEST_MASTER_HEX,
        "046522cabc5d80",
        255,
        "3048e917d855466160e73e37e4622c94",
        "30a08b95baad09a4",
    ),
    (
        TEST_MASTER_HEX,
        "046522cabc5d80",
        0x000105,
        "fe3394969315ba9c77eb7ba593aaae49",
        "0e96df7a907722ea",
    ),
    (
        TEST_MASTER_HEX,
        "046522cabc5d80",
        0x123456,
        "1dcf65fe6b2eeedb4563e5934e7f9fda",
        "51d62d0c5550d63b",
    ),
    (
        TEST_MASTER_HEX,
        "046522cabc5d80",
        0xffffff,
        "68e21bb8aa8efc9e0d2087dfc1b7be72",
        "9d03d07733279347",
    ),
    // Vector set 2: production-format UID 04123456789abc (from 20B golden roster entry)
    (
        TEST_MASTER_HEX,
        "04123456789abc",
        1,
        "4961dcbf964f7421bfb2525f0e51ad6c",
        "6119146c1570fc19",
    ),
    (
        TEST_MASTER_HEX,
        "04123456789abc",
        8,
        "baecf0bb61ea276e9764431915e40a4f",
        "3e2f6693beeeb4fc",
    ),
    (
        TEST_MASTER_HEX,
        "04123456789abc",
        255,
        "0aa6f43ed6c7a1abf471337bb0e86792",
        "18d517fea217ffc2",
    ),
    (
        TEST_MASTER_HEX,
        "04123456789abc",
        0x000105,
        "50981ea5a895395ecf3303fb3551e7a2",
        "a7dfac41e88e7ecc",
    ),
    (
        TEST_MASTER_HEX,
        "04123456789abc",
        0x123456,
        "a757859bbb1116384c5019fd5303ebc5",
        "539425aef96d0385",
    ),
    (
        TEST_MASTER_HEX,
        "04123456789abc",
        0xffffff,
        "520bd5b9c96d167a492accd025a31ff7",
        "186c9fecc2850411",
    ),
];

/// Shared golden 20-byte roster entry:
/// UID: 04123456789abc
/// Counter: 0x000105
/// Expiry: 1798761600 (0x6B36EC80)
/// Key Version: 1
/// Entry Gen: 1
/// Flags: 0
pub const GOLDEN_ROSTER_ENTRY_BYTES: [u8; 20] = [
    0x04, 0x12, 0x34, 0x56, 0x78, 0x9a, 0xbc, 0x05, 0x01, 0x00, 0x80, 0xec, 0x36, 0x6b, 0x01, 0x01,
    0x00, 0x00, 0x00, 0x00,
];

/// Shared chunk payload for 1 chunk of 1 (roster_gen = 100):
/// Unified wire format (0-based: chunk = 0, of = 1):
/// Header (14B) + Entry (20B) + CRC-32 (4B) = 38 bytes.
pub const GOLDEN_CHUNK_0BASED: [u8; 38] = [
    0x47, 0x4b, // magic: 0x4B47 "KG"
    0x64, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, // roster_gen: 100 u64
    0x00, 0x00, // chunk: 0 u16
    0x01, 0x00, // of: 1 u16
    // 20B entry:
    0x04, 0x12, 0x34, 0x56, 0x78, 0x9a, 0xbc, 0x05, 0x01, 0x00, 0x80, 0xec, 0x36, 0x6b, 0x01, 0x01,
    0x00, 0x00, 0x00, 0x00, // CRC-32 IEEE 802.3: 0x1877018E
    0x8e, 0x01, 0x77, 0x18,
];

/// Legacy constant kept for historical reference or backwards-compat test if needed.
pub const GOLDEN_CHUNK_FIRMWARE_0BASED: [u8; 38] = GOLDEN_CHUNK_0BASED;

/// Normative 10-reason vocabulary (Plan D2).
pub const EXPECTED_REASONS: &[&str] = &[
    "unknown_tag",
    "counter_replay",
    "counter_saturated",
    "expired",
    "inactive",
    "overridden",
    "cmac_fail",
    "uncommissioned",
    "policy_denied",
    "granted",
];

#[test]
fn test_sun_crypto_parity_vectors() {
    for &(master_hex, uid_hex, ctr, session_hex, cmac_hex) in SHARED_SUN_CRYPTO_VECTORS {
        let master = Key::from_hex(master_hex).expect("valid master hex");
        let uid = Uid::from_hex(uid_hex).expect("valid uid hex");
        let counter = TapCounter::from_u32(ctr);

        // 1. Diversification: tag_key = aes_cmac(master, [0x01 || uid])
        let tag_key: TagKey = diversify(&master, &uid);

        // 2. Session key: SV2 = 3CC300010080 || uid || counter_le
        let session = session_mac_key(&tag_key, &uid, &counter);
        assert_eq!(
            hex::encode(session),
            session_hex,
            "Session key mismatch for uid={} ctr={}",
            uid_hex,
            ctr
        );

        // 3. CMAC computation
        let cmac = cmac_for(&master, &uid, &counter);
        assert_eq!(
            hex::encode(cmac.0),
            cmac_hex,
            "CMAC mismatch for uid={} ctr={}",
            uid_hex,
            ctr
        );

        // 4. Verification
        let sun_cmac = SunCmac::from_hex(cmac_hex).expect("valid sun cmac hex");
        assert!(
            verify_sun(&uid, &counter, &sun_cmac, &tag_key).is_ok(),
            "verify_sun failed for uid={} ctr={}",
            uid_hex,
            ctr
        );
    }
}

#[test]
fn test_20b_roster_entry_layout_parity() {
    let entry = RosterEntry {
        uid: [0x04, 0x12, 0x34, 0x56, 0x78, 0x9a, 0xbc],
        counter: 0x000105,
        expiry_epoch: 1798761600,
        key_version: 1,
        entry_gen: 1,
        flags: 0,
    };

    let encoded = entry.to_bytes();
    assert_eq!(
        encoded, GOLDEN_ROSTER_ENTRY_BYTES,
        "20B RosterEntry wire layout mismatch"
    );

    let decoded = RosterEntry::decode(&encoded);
    assert_eq!(decoded, entry, "RosterEntry decode mismatch");
}

#[test]
fn test_reason_vocabulary_parity() {
    assert_eq!(
        reasons::ALL.len(),
        EXPECTED_REASONS.len(),
        "Reason count must be exactly 10"
    );
    for &expected in EXPECTED_REASONS {
        assert!(
            reasons::ALL.contains(&expected),
            "Missing reason in verifier reasons::ALL: {}",
            expected
        );
    }
}

#[test]
fn test_full_chunk_sync_codec_vectors() {
    // Verifier encodes unified 0-based chunk
    let entry = RosterEntry::decode(&GOLDEN_ROSTER_ENTRY_BYTES);
    let chunk_0based = SyncChunk {
        roster_gen: 100,
        chunk: 0,
        of: 1,
        entries: vec![entry],
    };
    let encoded = chunk_0based.encode().expect("encode 0-based chunk");
    assert_eq!(
        encoded,
        GOLDEN_CHUNK_0BASED.to_vec(),
        "Verifier 0-based chunk wire bytes mismatch"
    );

    let decoded = SyncChunk::decode(&encoded).expect("decode 0-based chunk");
    assert_eq!(decoded, chunk_0based);

    // Validate CRC on unified 0-based chunk format
    let data_len = HEADER_SIZE + ROSTER_ENTRY_SIZE;
    let computed_crc = crc32_ieee(&GOLDEN_CHUNK_0BASED[..data_len]);
    let stored_crc = u32::from_le_bytes(
        GOLDEN_CHUNK_0BASED[data_len..data_len + TRAILER_SIZE]
            .try_into()
            .unwrap(),
    );
    assert_eq!(
        computed_crc, stored_crc,
        "CRC32 mismatch on 0-based chunk literal"
    );
    assert_eq!(computed_crc, 0x1877018E);
}

/// Exhaustiveness Audit: Firm topic fixture enumerated from keygate-esp-access-devices
///
/// Every entry represents an MQTT topic constructed, published to, or subscribed to by
/// the firmware in `keygate-esp-access-devices/src/node.rs`.
/// File and line citations track the exact firmware source sites.
#[derive(Debug, PartialEq, Eq)]
pub enum FirmwareMqttOp {
    Publish {
        topic_pattern: &'static str,
        qos: u8,
        retained: bool,
        file_line: &'static str,
        trigger: &'static str,
    },
    Subscribe {
        topic_pattern: &'static str,
        qos: u8,
        file_line: &'static str,
        trigger: &'static str,
    },
}

pub const FIRMWARE_ENUMERATED_TOPICS: &[FirmwareMqttOp] = &[
    // Publications:
    FirmwareMqttOp::Publish {
        topic_pattern: "access/{id}/auth",
        qos: 0, // default minimq QoS0
        retained: false,
        file_line: "src/node.rs:1026,1573",
        trigger: "Draining AUTH_OUTBOUND queue (legacy auth request)",
    },
    FirmwareMqttOp::Publish {
        topic_pattern: "access/{id}/presence",
        qos: 1, // .qos(minimq::QoS::AtLeastOnce) on refresh, QoS0 default on initial with .retain()
        retained: true,
        file_line: "src/node.rs:1028,1332,1476",
        trigger: "Initial connect online announcement and 60s periodic refresh",
    },
    FirmwareMqttOp::Publish {
        topic_pattern: "access/{id}/log",
        qos: 0,
        retained: false,
        file_line: "src/node.rs:1029,1322,1552",
        trigger: "Post-connect ring buffer flush (up to 12 lines) and live LOG_OUTBOUND drain",
    },
    FirmwareMqttOp::Publish {
        topic_pattern: "access/{id}/ota/status",
        qos: 1,
        retained: false,
        file_line: "src/node.rs:1036,1786",
        trigger: "OTA erase progress, completion, error, or gap hold (awaiting {written})",
    },
    // Doorbell card (text BELL tapped): the reader rings the bell itself.
    // Topic/payload constants live in src/bell.rs; the pump publishes ahead
    // of the v2/outbox work (keygate-esp-access-devices 3c59215).
    FirmwareMqttOp::Publish {
        topic_pattern: "bell",
        qos: 1,
        retained: false,
        file_line: "src/bell.rs:27,35 src/node.rs:1869,1880",
        trigger: "Doorbell card tap: BELL_OUTBOUND drained, request younger than 3 s",
    },
    FirmwareMqttOp::Publish {
        topic_pattern: "keygate/v2/{id}/hello",
        qos: 1,
        retained: false,
        file_line: "src/node.rs:1039,1449",
        trigger: "Post-connect greeting with roster_gen, key_versions, and outbox_depth",
    },
    FirmwareMqttOp::Publish {
        topic_pattern: "keygate/v2/{id}/tap",
        qos: 1,
        retained: false,
        file_line: "src/node.rs:1040,1641",
        trigger: "Consult tap request on NFC card read",
    },
    FirmwareMqttOp::Publish {
        topic_pattern: "keygate/v2/{id}/report",
        qos: 1,
        retained: false,
        file_line: "src/node.rs:1041,1663,1740",
        trigger: "Immediate decision outcome report or 100ms periodic WAL outbox flush",
    },
    FirmwareMqttOp::Publish {
        topic_pattern: "keygate/v2/{id}/diag",
        qos: 0,
        retained: false,
        file_line: "src/node.rs:1038,1524",
        trigger: "Non-destructive drain dump response triggered by diag/drain",
    },
    FirmwareMqttOp::Publish {
        topic_pattern: "writer/{id}/claim",
        qos: 1,
        retained: false,
        file_line: "src/node.rs:1031,1595,1890",
        trigger: "Wildcard tap claim request in ClaimWait state",
    },
    FirmwareMqttOp::Publish {
        topic_pattern: "writer/{id}/done",
        qos: 1,
        retained: false,
        file_line: "src/node.rs:1032,1619,1911",
        trigger: "Provisioning job completion or explicit failure report",
    },
    // Subscriptions:
    FirmwareMqttOp::Subscribe {
        topic_pattern: "access/{id}/cmd",
        qos: 0,
        file_line: "src/node.rs:1027,1361",
        trigger: "Inbound door unlock commands from verifier",
    },
    FirmwareMqttOp::Subscribe {
        topic_pattern: "access/{id}/presence",
        qos: 0,
        file_line: "src/node.rs:1028,1363",
        trigger: "Self-echo liveness monitor in connectivity pump",
    },
    FirmwareMqttOp::Subscribe {
        topic_pattern: "access/{id}/ota/meta",
        qos: 1,
        file_line: "src/node.rs:1033,1365",
        trigger: "Inbound OTA update metadata from ota-push.py",
    },
    FirmwareMqttOp::Subscribe {
        topic_pattern: "access/{id}/ota/data",
        qos: 1,
        file_line: "src/node.rs:1034,1366",
        trigger: "Inbound OTA firmware binary data chunks",
    },
    FirmwareMqttOp::Subscribe {
        topic_pattern: "access/{id}/ota/end",
        qos: 1,
        file_line: "src/node.rs:1035,1367",
        trigger: "Inbound OTA stream finalization trigger",
    },
    FirmwareMqttOp::Subscribe {
        topic_pattern: "keygate/v2/{id}/ack",
        qos: 1,
        file_line: "src/node.rs:1042,1368",
        trigger: "Inbound consult ack or report ack from verifier",
    },
    FirmwareMqttOp::Subscribe {
        topic_pattern: "keygate/v2/{id}/sync",
        qos: 1,
        file_line: "src/node.rs:1043,1369",
        trigger: "Inbound roster sync chunks or authoritative flip from verifier",
    },
    FirmwareMqttOp::Subscribe {
        topic_pattern: "keygate/v2/{id}/commission",
        qos: 1,
        file_line: "src/node.rs:1044,1370",
        trigger: "Inbound master key commissioning payload from verifier",
    },
    FirmwareMqttOp::Subscribe {
        topic_pattern: "keygate/v2/{id}/diag/drain",
        qos: 0,
        file_line: "src/node.rs:1037,1364",
        trigger: "Inbound trigger to dump diagnostic log ring",
    },
    FirmwareMqttOp::Subscribe {
        topic_pattern: "writer/{id}/job",
        qos: 0,
        file_line: "src/node.rs:1030,1362",
        trigger: "Inbound provisioning job or claim response",
    },
];

#[test]
fn protocol_contract_covers_entire_firmware_topic_enumeration() {
    let contract_doc = include_str!("../docs/protocol-contract.md");
    let mut contract_entries = Vec::new();

    for line in contract_doc.lines() {
        let line = line.trim();
        if !line.starts_with('|')
            || line.starts_with("| :---")
            || line.starts_with("| Topic Pattern")
        {
            continue;
        }
        let cols: Vec<&str> = line.split('|').map(|c| c.trim()).collect();
        if cols.len() < 4 {
            continue;
        }
        let topic_pattern = cols[1].trim_matches('`');
        let publisher = cols[2];
        let subscriber = cols[3];

        if publisher.contains("Device") {
            contract_entries.push(("publish", topic_pattern));
        }
        if subscriber.contains("Device") {
            contract_entries.push(("subscribe", topic_pattern));
        }
    }

    // Verify EVERY enumerated firmware topic is present in the contract
    for op in FIRMWARE_ENUMERATED_TOPICS {
        match op {
            FirmwareMqttOp::Publish {
                topic_pattern,
                file_line,
                trigger,
                ..
            } => {
                let found = contract_entries
                    .iter()
                    .any(|(dir, pat)| *dir == "publish" && *pat == *topic_pattern);
                assert!(
                    found,
                    "Contract table missing publication row for topic: {topic_pattern} (cited at {file_line}, trigger: {trigger})"
                );
            }
            FirmwareMqttOp::Subscribe {
                topic_pattern,
                file_line,
                trigger,
                ..
            } => {
                let found = contract_entries
                    .iter()
                    .any(|(dir, pat)| *dir == "subscribe" && *pat == *topic_pattern);
                assert!(
                    found,
                    "Contract table missing subscription row for topic: {topic_pattern} (cited at {file_line}, trigger: {trigger})"
                );
            }
        }
    }

    // Flag any contract entries not present in active firmware enumeration
    let mut stale_or_aspirational = Vec::new();
    for (dir, topic_pattern) in &contract_entries {
        let found = FIRMWARE_ENUMERATED_TOPICS.iter().any(|op| match op {
            FirmwareMqttOp::Publish {
                topic_pattern: p, ..
            } => *dir == "publish" && p == topic_pattern,
            FirmwareMqttOp::Subscribe {
                topic_pattern: p, ..
            } => *dir == "subscribe" && p == topic_pattern,
        });
        if !found {
            stale_or_aspirational.push((*dir, *topic_pattern));
        }
    }

    // Expect exactly 2 deprecated / backward-compatibility rows:
    // 1. `access/{id}/acl` (Subscribe: retired in 0.5.2, maintained for backward-compatibility in EMQX ACLs)
    // 2. `writer/{id}/job` (Publish: verifier EMQX ACL rule allows publish, but firmware only subscribes)
    assert_eq!(
        stale_or_aspirational,
        vec![
            ("publish", "writer/{id}/job"),
            ("subscribe", "access/{id}/acl"),
        ],
        "Unexpected delta between contract table and firmware enumeration: {:?}",
        stale_or_aspirational
    );
}
