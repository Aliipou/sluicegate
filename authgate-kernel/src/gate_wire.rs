//! JSON wire for the v2 TCB gate (D-20): the single verification entry point that every
//! binding (PyO3 `gate_execute_json`, C ABI `freedom_kernel_verify`, wasm
//! `gate_execute_json_wasm`) calls. It decodes a request, runs
//! `tcb::call_gate::CallGate::execute` and returns a signed decision. NOT in the TCB:
//! it only converts types. Every authorization decision is made by `CallGate`.
//!
//! Request (all byte fields are lowercase or uppercase hex; unknown fields are rejected):
//! ```json
//! { "root_key": "<32-byte ed25519 key>", "now": 1700000000,
//!   "action": { "actor_id": "<32>", "resource_hash": "<32>", "required_rights": 1,
//!               "capability_proofs": [ { "proof_hash": "<32>", "subject_id": "<32>",
//!                   "resource_hash": "<32>", "rights": 1, "expiry": 0, "epoch": 1,
//!                   "parent_hash": null, "signature": "<64>", "issuer_pubkey": "<32>" } ],
//!               "revocation_proofs": [], "nonce": "<16>", "timestamp": 0, "min_epoch": 1,
//!               "requires_consent": false, "consent_proofs": [], "binding_hash": "<32>" } }
//! ```
//! `parent_hash: null` means a root-issued proof; otherwise the proof is delegated from the
//! proof with that hash. `now` is the caller's clock (Unix seconds); the kernel has no clock.
//!
//! Response: `{ "permitted": bool, "reason": string|null, "binding_hash": hex, "signature",
//! "signing_key", "key_id", "timestamp" (= now), "nonce" }`. The signature covers
//! `crypto::canonical_bytes(binding_hash_hex, permitted, [reason], now, nonce)`. There is
//! no unsigned variant (D-25).

use ed25519_dalek::VerifyingKey;
use serde::{Deserialize, Serialize};

use crate::tcb::call_gate::CallGate;
use crate::tcb::consent::ConsentRecord;
use crate::tcb::types::{CanonicalAction, CapabilityProof, Decision, IssuerRef, RevocationProof};

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GateRequest {
    pub root_key: String,
    pub now: u64,
    pub action: ActionWireV2,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ActionWireV2 {
    pub actor_id: String,
    pub resource_hash: String,
    pub required_rights: u64,
    pub capability_proofs: Vec<ProofWire>,
    #[serde(default)]
    pub revocation_proofs: Vec<RevocationWire>,
    pub nonce: String,
    pub timestamp: u64,
    pub min_epoch: u64,
    #[serde(default)]
    pub requires_consent: bool,
    #[serde(default)]
    pub consent_proofs: Vec<ConsentWire>,
    pub binding_hash: String,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProofWire {
    pub proof_hash: String,
    pub subject_id: String,
    pub resource_hash: String,
    pub rights: u64,
    pub expiry: u64,
    pub epoch: u64,
    #[serde(default)]
    pub parent_hash: Option<String>,
    pub signature: String,
    pub issuer_pubkey: String,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RevocationWire {
    pub target_proof_hash: String,
    pub revoked_at: u64,
    pub signature: String,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ConsentWire {
    pub grantor: String,
    pub grantee: String,
    pub resource_hash: String,
    pub rights: u64,
    pub expires_at: u64,
    pub revocable: bool,
    pub nonce: String,
    pub consent_id: String,
    pub signature: String,
    pub grantor_pubkey: String,
}

#[derive(Debug, Serialize)]
pub struct GateResponse {
    pub permitted: bool,
    pub reason: Option<String>,
    pub binding_hash: String,
    pub signature: String,
    pub signing_key: String,
    pub key_id: String,
    pub timestamp: u64,
    pub nonce: String,
}

fn bytes<const N: usize>(s: &str, field: &str) -> Result<[u8; N], String> {
    let v = hex::decode(s).map_err(|e| format!("{field}: invalid hex ({e})"))?;
    v.try_into().map_err(|_| format!("{field}: expected {N} bytes"))
}

fn proof(p: &ProofWire) -> Result<CapabilityProof, String> {
    let issuer = match &p.parent_hash {
        None => IssuerRef::Root,
        Some(h) => IssuerRef::Delegated { parent_hash: bytes(h, "parent_hash")? },
    };
    Ok(CapabilityProof {
        proof_hash: bytes(&p.proof_hash, "proof_hash")?,
        subject_id: bytes(&p.subject_id, "subject_id")?,
        resource_hash: bytes(&p.resource_hash, "resource_hash")?,
        rights: p.rights,
        expiry: p.expiry,
        epoch: p.epoch,
        issuer,
        signature: bytes(&p.signature, "signature")?,
        issuer_pubkey: bytes(&p.issuer_pubkey, "issuer_pubkey")?,
    })
}

fn revocation(r: &RevocationWire) -> Result<RevocationProof, String> {
    Ok(RevocationProof {
        target_proof_hash: bytes(&r.target_proof_hash, "target_proof_hash")?,
        revoked_at: r.revoked_at,
        signature: bytes(&r.signature, "signature")?,
    })
}

fn consent(c: &ConsentWire) -> Result<ConsentRecord, String> {
    Ok(ConsentRecord {
        grantor: bytes(&c.grantor, "grantor")?,
        grantee: bytes(&c.grantee, "grantee")?,
        resource_hash: bytes(&c.resource_hash, "resource_hash")?,
        rights: c.rights,
        expires_at: c.expires_at,
        revocable: c.revocable,
        nonce: bytes(&c.nonce, "nonce")?,
        consent_id: bytes(&c.consent_id, "consent_id")?,
        signature: bytes(&c.signature, "signature")?,
        grantor_pubkey: bytes(&c.grantor_pubkey, "grantor_pubkey")?,
    })
}

/// Decode the wire action into the TCB's `CanonicalAction` (no checks beyond decoding;
/// the binding hash, signatures and every rule are checked by `CallGate`).
pub fn canonical_action(a: &ActionWireV2) -> Result<CanonicalAction, String> {
    Ok(CanonicalAction {
        actor_id: bytes(&a.actor_id, "actor_id")?,
        resource_hash: bytes(&a.resource_hash, "resource_hash")?,
        required_rights: a.required_rights,
        capability_proofs: a.capability_proofs.iter().map(proof).collect::<Result<_, _>>()?,
        revocation_proofs: a.revocation_proofs.iter().map(revocation).collect::<Result<_, _>>()?,
        nonce: bytes(&a.nonce, "nonce")?,
        timestamp: a.timestamp,
        min_epoch: a.min_epoch,
        requires_consent: a.requires_consent,
        consent_proofs: a.consent_proofs.iter().map(consent).collect::<Result<_, _>>()?,
        binding_hash: bytes(&a.binding_hash, "binding_hash")?,
    })
}

/// Run one request through `CallGate` and return the signed decision.
pub fn execute(req: &GateRequest) -> Result<GateResponse, String> {
    let root = VerifyingKey::from_bytes(&bytes::<32>(&req.root_key, "root_key")?)
        .map_err(|_| "root_key: not a valid ed25519 public key".to_string())?;
    let action = canonical_action(&req.action)?;
    let decision = CallGate::new(root).execute(&action, req.now);
    let (permitted, reason) = match decision {
        Decision::Permit => (true, None),
        Decision::Deny { reason } => (false, Some(reason.to_string())),
    };
    let binding_hash = hex::encode(action.binding_hash);
    let violations: Vec<String> = reason.clone().into_iter().collect();
    let (signature, signing_key, key_id, timestamp, nonce) =
        crate::crypto::sign_canonical_at(&binding_hash, permitted, &violations, req.now);
    Ok(GateResponse { permitted, reason, binding_hash, signature, signing_key, key_id, timestamp, nonce })
}

/// JSON in, JSON out: the function every binding calls.
pub fn execute_json(input: &str) -> Result<String, String> {
    let req: GateRequest = serde_json::from_str(input).map_err(|e| format!("parse: {e}"))?;
    let resp = execute(&req)?;
    serde_json::to_string(&resp).map_err(|e| e.to_string())
}

#[cfg(test)]
#[path = "gate_wire_tests.rs"]
mod tests;
