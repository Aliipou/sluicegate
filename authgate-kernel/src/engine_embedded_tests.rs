//! D-26: the `embedded` feature must never disable expiry.
//! On main, `now_secs()` returned 0.0 under `embedded`, so every claim with an
//! `expires_at` > 0 stayed valid forever. Run with:
//!   cargo test --lib --no-default-features --features embedded -- embedded_clock

use crate::engine::verify;
use crate::wire::{ActionWire, OwnershipRegistryWire};

fn registry(expires_at: Option<f64>) -> OwnershipRegistryWire {
    serde_json::from_value(serde_json::json!({
        "claims": [{
            "holder": {"name": "alice", "kind": "HUMAN"},
            "resource": {"name": "db", "rtype": "file"},
            "can_read": true,
            "expires_at": expires_at
        }]
    }))
    .unwrap()
}

fn read_db() -> ActionWire {
    serde_json::from_value(serde_json::json!({
        "action_id": "read-db",
        "actor": {"name": "alice", "kind": "HUMAN"},
        "resources_read": [{"name": "db", "rtype": "file"}]
    }))
    .unwrap()
}

#[test]
fn embedded_clock_claim_without_expiry_is_usable() {
    assert!(verify(&registry(None), &read_db()).permitted);
}

/// Expired at t=1 s. Whatever clock is (or is not) installed, it is later than that.
#[test]
fn embedded_clock_expired_claim_is_denied() {
    let r = verify(&registry(Some(1.0)), &read_db());
    assert!(!r.permitted, "embedded build treated an expired claim as valid: {:?}", r.violations);
}
