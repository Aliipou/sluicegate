#![forbid(unsafe_code)]
//! CallGate — the only public entry point into the TCB.
//!
//! AT-7.5 structural closure: `engine::verify` is `pub(crate)`, so no code
//! outside this crate can reach it directly. All external callers must go
//! through `CallGate::execute`, which unconditionally invokes verify().
//!
//! This means "adapter bypasses verify()" is a compile-time type error, not
//! a runtime policy that can be misconfigured or forgotten.
//!
//! # Security contract
//! - `root_key` is the trust anchor. Supply it once at construction time from
//!   a secure source (HSM, provisioned secret, etc.). Never update it at runtime.
//! - Protocol v2 (owner decision D2, MB-F1): the minimum epoch and the revocation list come ONLY from the
//!   host's `TrustedState`, owned by the gate. `execute(&self, ..)` takes no state, and the action no longer has
//!   these fields, so code that can only build actions and call `execute` cannot lower the epoch or drop a
//!   revocation. Only the holder of `&mut CallGate` (the host) can change the state, and only monotonically:
//!   the epoch can only rise, revocations can only be added (and must be root-signed v2 revocations).
//! - `now` (Unix seconds) is caller-supplied. Clock integrity is the caller's
//!   responsibility. A compromised clock is out-of-scope for this module.
//! - The `action` struct must be sealed (binding_hash computed) by the adapter
//!   before calling execute(). Tampering after sealing is detected by Layer 1.

use ed25519_dalek::VerifyingKey;
use crate::tcb::engine::{verify, verify_revocation_sig};
use crate::tcb::types::{CanonicalAction, Decision, RevocationProof, PROTOCOL_VERSION};

/// Host-owned revocation state (v2). Fields are private: the kernel reads it, only `&mut` methods change it.
#[derive(Debug)]
pub struct TrustedState {
    min_epoch: u64,
    revocations: Vec<RevocationProof>,
}

impl TrustedState {
    /// The host's current minimum epoch, and no revocations.
    pub const fn new(min_epoch: u64) -> Self {
        Self { min_epoch, revocations: Vec::new() }
    }
    pub fn min_epoch(&self) -> u64 {
        self.min_epoch
    }
    pub fn revocations(&self) -> &[RevocationProof] {
        &self.revocations
    }
    /// Monotone: a lower value is ignored (an epoch, once raised, stays raised).
    pub fn raise_min_epoch(&mut self, epoch: u64) {
        if epoch > self.min_epoch {
            self.min_epoch = epoch;
        }
    }
    /// Adds a revocation if it is a v2 Ed25519 revocation signed by `root_key`.
    pub fn add_revocation(&mut self, rev: RevocationProof, root_key: &VerifyingKey) -> Result<(), &'static str> {
        if rev.version != PROTOCOL_VERSION || rev.sig_alg != crate::tcb::types::SIG_ALG_ED25519 {
            return Err(crate::tcb::types::DENY_VERSION);
        }
        if !verify_revocation_sig(&rev, root_key) {
            return Err("revocation is not signed by the root key");
        }
        self.revocations.push(rev);
        Ok(())
    }
    /// Tests only: revocations installed WITHOUT the root-signature check, so tests can show that `engine::verify`
    /// itself still ignores forged or wrong-version revocations (defence in depth).
    #[cfg(test)]
    pub(crate) fn with_revocations_unchecked(min_epoch: u64, revocations: Vec<RevocationProof>) -> Self {
        Self { min_epoch, revocations }
    }
}

/// The sole public gateway into the kernel.
///
/// Construct once with the trust anchor root key and the host's `TrustedState`. Call `execute` for every
/// action that must be capability-checked.
pub struct CallGate {
    root_key: VerifyingKey,
    state: TrustedState,
}

impl CallGate {
    pub fn new(root_key: VerifyingKey, state: TrustedState) -> Self {
        Self { root_key, state }
    }

    /// Host only: the gate's trusted state (raise the epoch, add revocations).
    pub fn state_mut(&mut self) -> &mut TrustedState {
        &mut self.state
    }

    pub fn state(&self) -> &TrustedState {
        &self.state
    }

    /// Host only: add a root-signed v2 revocation (checked against this gate's root key).
    pub fn revoke(&mut self, rev: RevocationProof) -> Result<(), &'static str> {
        self.state.add_revocation(rev, &self.root_key)
    }

    /// Verify `action` against this gate's root key and trusted state at time `now`.
    ///
    /// This is the only path that reaches `engine::verify`. No other public
    /// function exists that can invoke kernel verification.
    pub fn execute(&self, action: &CanonicalAction, now: u64) -> Decision {
        verify(action, &self.root_key, &self.state, now)
    }
}

#[cfg(test)]
#[path = "call_gate_tests.rs"]
mod tests;
