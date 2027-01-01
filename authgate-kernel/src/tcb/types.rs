/// v2 TCB types — stateless, proof-chain-based authority model.
///
/// No registry. All authority lives in signed capability proofs.
/// The root key is passed into verify() — no global state, no singleton.
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;

use crate::tcb::consent::ConsentRecord;
#[cfg(verus_keep_ghost)]
use vstd::prelude::*;

pub type Bytes16 = [u8; 16];
pub type Bytes32 = [u8; 32];
pub type Bytes64 = [u8; 64];

/// Protocol version 2 (owner decision D2, 2026-12-25; migration: docs/PROTOCOL_V2.md). Every capability proof,
/// revocation, consent and action carries it, and it is the first byte of every signed message and hash preimage.
/// Anything with another version is denied with `DENY_VERSION` before any other check.
#[cfg_attr(verus_keep_ghost, verus_verify)]
pub const PROTOCOL_VERSION: u8 = 2;
#[cfg_attr(verus_keep_ghost, verus_verify)]
pub const DENY_VERSION: &str =
    "unsupported protocol version or signature algorithm (v2 with Ed25519 required; see docs/PROTOCOL_V2.md)";
/// Signature algorithm ids (D-27). Every signed object (capability, revocation, consent) carries one, and it is signed
/// and hashed right after the domain tag. v2 accepts only Ed25519; anything else is denied with `DENY_VERSION`.
#[cfg_attr(verus_keep_ghost, verus_verify)]
pub const SIG_ALG_ED25519: u8 = 1;
/// RESERVED for protocol v3: hybrid ML-DSA-65 + Ed25519 (both must verify). Not accepted by v2; reserved now so v3 can
/// add it without a wire-format break.
pub const SIG_ALG_HYBRID_MLDSA65_ED25519: u8 = 2;
/// Domain-separation tags (v2): one per signed message / hash preimage type. Fixed 16 bytes and pairwise distinct,
/// so the bytes of one message type can never be read as another's (no signature or hash reuse across types).
pub const TAG_CAP_SIGN: &[u8; 16] = b"SG2/cap.signing.";
pub const TAG_CAP_HASH: &[u8; 16] = b"SG2/cap.content.";
pub const TAG_REV_SIGN: &[u8; 16] = b"SG2/rev.signing.";
pub const TAG_REV_HASH: &[u8; 16] = b"SG2/rev.content.";
pub const TAG_CNS_SIGN: &[u8; 16] = b"SG2/cns.signing.";
pub const TAG_CNS_HASH: &[u8; 16] = b"SG2/cns.content.";
pub const TAG_CNS_ID: &[u8; 16] = b"SG2/cns.idhash..";
pub const TAG_ACTION: &[u8; 16] = b"SG2/act.binding.";

/// `version ‖ tag`: the start of every v2 signed message and hash preimage.
pub fn preamble(version: u8, tag: &[u8; 16]) -> Vec<u8> {
    let mut b = Vec::with_capacity(160);
    b.push(version);
    b.extend_from_slice(tag);
    b
}

/// `version ‖ tag ‖ sig_alg`: the start of every v2 message or preimage of a SIGNED object (D-27).
pub fn signed_preamble(version: u8, tag: &[u8; 16], sig_alg: u8) -> Vec<u8> {
    let mut b = preamble(version, tag);
    b.push(sig_alg);
    b
}

/// Rights bitmask. Extend by adding constants — do not reuse bit positions.
pub type Rights = u64;
pub const RIGHT_READ: Rights           = 1 << 0;
pub const RIGHT_WRITE: Rights          = 1 << 1;
// Visible to the Verus proof of tcb::dag (a no-op outside the Verus driver).
#[cfg_attr(verus_keep_ghost, verus_verify)]
pub const RIGHT_DELEGATE: Rights       = 0b100; // = 1 << 2; a literal so the Aeneas translation is a plain constant
pub const RIGHT_EXECUTE: Rights        = 1 << 3;
pub const RIGHT_SPAWN: Rights          = 1 << 4;
pub const RIGHT_NETWORK: Rights        = 1 << 5;
pub const RIGHT_MODEL_INVOKE: Rights   = 1 << 6;
pub const RIGHT_POLICY_MODIFY: Rights  = 1 << 7;
/// May grant consent over a resource: a `ConsentRecord`'s grantor must hold a root-chained proof carrying this right.
// Visible to the Verus proof of tcb::engine (D-29); a literal, like RIGHT_DELEGATE, so the Aeneas translation is a plain constant.
#[cfg_attr(verus_keep_ghost, verus_verify)]
pub const RIGHT_CONSENT_GRANT: Rights  = 0x100; // = 1 << 8

/// Who issued this capability proof node.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum IssuerRef {
    /// Signed directly by the root key (trust anchor).
    Root,
    /// Signed by an intermediate delegator identified by their proof's hash.
    Delegated { parent_hash: Bytes32 },
}

/// One node in a capability delegation chain.
///
/// The chain runs from a root-signed grant down to the leaf (the actor's proof).
/// Each intermediate node is signed by the delegator's own key, and that key's
/// authority must itself be traceable back to the root (via its own proof node).
#[derive(Debug, Clone)]
pub struct CapabilityProof {
    /// Protocol version (`PROTOCOL_VERSION`); signed and hashed.
    pub version: u8,
    /// Signature algorithm (`SIG_ALG_ED25519` in v2; D-27); signed and hashed.
    pub sig_alg: u8,
    /// SHA-256 of `signing_message()`. Used as this node's identifier.
    pub proof_hash: Bytes32,
    /// The principal this capability was issued to (actor's identity hash).
    pub subject_id: Bytes32,
    /// SHA-256 of the canonical resource descriptor.
    pub resource_hash: Bytes32,
    /// Rights bitmask granted. Child ⊆ parent (enforced by validate_chain).
    pub rights: Rights,
    /// Unix seconds. Proof invalid if `expiry < now`.
    pub expiry: u64,
    /// Epoch this proof was issued in. Proof invalid if `epoch < current_epoch`.
    /// This closes the "stale-but-valid resurrection" gap: advancing the epoch
    /// invalidates all proofs from prior epochs without explicit revocation lists.
    pub epoch: u64,
    pub issuer: IssuerRef,
    /// ed25519 signature over `signing_message()` by the issuer's key.
    pub signature: Bytes64,
    /// Public key of the issuer (32 bytes, ed25519 compressed point).
    pub issuer_pubkey: Bytes32,
}

impl CapabilityProof {
    /// Canonical bytes over which `signature` is computed: `version ‖ TAG_CAP_SIGN ‖ fields`.
    /// Field order is fixed — any change is a protocol version bump.
    pub fn signing_message(&self) -> Vec<u8> {
        let mut msg = signed_preamble(self.version, TAG_CAP_SIGN, self.sig_alg);
        msg.extend_from_slice(&self.subject_id);
        msg.extend_from_slice(&self.resource_hash);
        msg.extend_from_slice(&self.rights.to_be_bytes());
        msg.extend_from_slice(&self.expiry.to_be_bytes());
        msg.extend_from_slice(&self.epoch.to_be_bytes());
        match &self.issuer {
            IssuerRef::Root => msg.push(0x00),
            IssuerRef::Delegated { parent_hash } => {
                msg.push(0x01);
                msg.extend_from_slice(parent_hash);
            }
        }
        msg.extend_from_slice(&self.issuer_pubkey);
        msg
    }

    /// Canonical bytes for `CanonicalAction::compute_hash()` and the content hash (`dag::content_hash`):
    /// `version ‖ TAG_CAP_HASH ‖ fields`. v2: the issuer (Root / Delegated{parent_hash}) is covered (SER-1, MB-F3).
    pub fn to_canonical_bytes(&self) -> Vec<u8> {
        let mut b = signed_preamble(self.version, TAG_CAP_HASH, self.sig_alg);
        b.extend_from_slice(&self.proof_hash);
        b.extend_from_slice(&self.subject_id);
        b.extend_from_slice(&self.resource_hash);
        b.extend_from_slice(&self.rights.to_be_bytes());
        b.extend_from_slice(&self.expiry.to_be_bytes());
        b.extend_from_slice(&self.epoch.to_be_bytes());
        match &self.issuer {
            IssuerRef::Root => b.push(0x00),
            IssuerRef::Delegated { parent_hash } => {
                b.push(0x01);
                b.extend_from_slice(parent_hash);
            }
        }
        b.extend_from_slice(&self.signature);
        b.extend_from_slice(&self.issuer_pubkey);
        b
    }
}

/// A root-signed revocation notice for a single capability proof.
///
/// Revocation proofs are a secondary, emergency mechanism.
/// Primary revocation is epoch advancement — raising the host's `TrustedState` min epoch
/// invalidates all proofs from prior epochs without any revocation list.
/// v2: revocations reach the kernel only through the host's `TrustedState` (call_gate.rs), never the action.
#[derive(Debug, Clone)]
pub struct RevocationProof {
    /// Protocol version (`PROTOCOL_VERSION`); signed.
    pub version: u8,
    /// Signature algorithm (`SIG_ALG_ED25519` in v2; D-27); signed.
    pub sig_alg: u8,
    /// Proof hash of the capability being revoked.
    pub target_proof_hash: Bytes32,
    /// Unix seconds when this revocation was issued.
    pub revoked_at: u64,
    /// ed25519 signature by root key over `signing_message()` = `version ‖ TAG_REV_SIGN ‖ sig_alg ‖ target ‖ revoked_at(be)`.
    pub signature: Bytes64,
}

impl RevocationProof {
    pub fn to_canonical_bytes(&self) -> Vec<u8> {
        let mut b = signed_preamble(self.version, TAG_REV_HASH, self.sig_alg);
        b.extend_from_slice(&self.target_proof_hash);
        b.extend_from_slice(&self.revoked_at.to_be_bytes());
        b.extend_from_slice(&self.signature);
        b
    }

    pub fn signing_message(&self) -> Vec<u8> {
        let mut msg = signed_preamble(self.version, TAG_REV_SIGN, self.sig_alg);
        msg.extend_from_slice(&self.target_proof_hash);
        msg.extend_from_slice(&self.revoked_at.to_be_bytes());
        msg
    }
}

/// The canonical, tamper-evident representation of an action request.
///
/// Constructed by the (untrusted) adapter layer.
/// The kernel verifies `binding_hash` before processing any proof —
/// any field modification after construction changes the hash and is rejected.
///
/// This is the Canonicalization Gate (Layer 1 of the non-exploitable boundary).
#[derive(Debug, Clone)]
pub struct CanonicalAction {
    /// Protocol version (`PROTOCOL_VERSION`); hashed into `binding_hash`.
    pub version: u8,
    /// Identity hash of the actor requesting the action.
    pub actor_id: Bytes32,
    /// SHA-256 of the canonical resource descriptor.
    pub resource_hash: Bytes32,
    /// Rights the actor claims to need.
    pub required_rights: Rights,
    /// Capability proofs bundled with this request.
    pub capability_proofs: Vec<CapabilityProof>,
    /// Random nonce — prevents replay of a prior Permit result.
    pub nonce: Bytes16,
    /// Unix seconds when this action request was constructed.
    pub timestamp: u64,
    // v2 (MB-F1): no `min_epoch` and no `revocation_proofs` here. The adapter builds and seals this struct with an
    // unkeyed hash, so it could choose both; they come from the host's `TrustedState` (call_gate.rs) instead.
    /// Whether this action requires consent from an affected party.
    /// Set by the UNTRUSTED adapter (same trust assumption as
    /// `required_rights`); the binding hash makes it tamper-evident
    /// after construction. See `crate::tcb::consent` for the full model.
    pub requires_consent: bool,
    /// Consent records bundled with this request (see ConsentRecord docs).
    pub consent_proofs: Vec<ConsentRecord>,
    /// SHA-256 of all fields above, in canonical order.
    /// Kernel recomputes and rejects if mismatched.
    pub binding_hash: Bytes32,
}

impl CanonicalAction {
    /// Compute the canonical hash of all fields except `binding_hash` itself.
    /// Length-prefixes on lists prevent extension attacks.
    pub fn compute_hash(&self) -> Bytes32 {
        let mut h = Sha256::new();
        h.update(preamble(self.version, TAG_ACTION));
        h.update(self.actor_id);
        h.update(self.resource_hash);
        h.update(self.required_rights.to_be_bytes());
        h.update(self.nonce);
        h.update(self.timestamp.to_be_bytes());
        h.update((self.capability_proofs.len() as u32).to_be_bytes());
        for cap in &self.capability_proofs {
            h.update(cap.to_canonical_bytes());
        }
        h.update([self.requires_consent as u8]);
        h.update((self.consent_proofs.len() as u32).to_be_bytes());
        for consent in &self.consent_proofs {
            h.update(consent.to_canonical_bytes());
        }
        h.finalize().into()
    }

    /// Constant-time comparison to prevent timing attacks on the gate check.
    // Verus (status/VERUS_ENGINE.md): an Oracle function of the engine proof (opaque; uninterpreted contract).
    #[cfg_attr(verus_keep_ghost, verus_verify(external_body))]
    #[cfg_attr(verus_keep_ghost, verus_spec(r => ensures r == crate::tcb::engine::spec::spec_binding_ok(*self)))]
    pub fn verify_binding(&self) -> bool {
        let computed = self.compute_hash();
        computed.ct_eq(&self.binding_hash).into()
    }
}

/// The kernel's decision for an action.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Decision {
    Permit,
    Deny { reason: &'static str },
}

impl Decision {
    pub fn is_permit(&self) -> bool {
        matches!(self, Decision::Permit)
    }
}
