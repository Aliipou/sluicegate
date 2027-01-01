/// TCB — Trusted Computing Base.
///
/// Everything in this module is subject to formal verification (Kani + Lean 4).
/// Everything outside this module is UNTRUSTED — adapters, FFI, registry, verifier.
///
/// # TCB surface area (intentionally minimal)
/// - `types`     — data types only; zero logic, zero IO
/// - `dag`       — delegation chain validation
/// - `call_gate` — the ONLY public entry point into the kernel (AT-7.5 closure)
/// - `engine`    — `pub(crate)` verify(); reachable only through `call_gate`
///
/// # NOT in the TCB (policy/orchestration layer)
/// - `crate::sequence` — SequenceContext; tracks accumulated rights, enforces nothing
///
/// # Public API surface
/// External callers use `CallGate::execute()`. The `engine::verify` function is
/// `pub(crate)` — it is a compile-time type error to call it from outside this crate.
///
/// # Invariants enforced here (see formal/lean4/Invariants.lean for proofs)
/// - INV-ATTENUATION:  child.rights ⊆ parent.rights in every chain
/// - INV-RESOURCE-PROP: every delegation node covers the same resource as its parent
/// - INV-SUBJECT:      capability.subject_id == action.actor_id
/// - INV-RESOURCE:     capability.resource_hash == action.resource_hash
/// - INV-EXPIRY:       capability.expiry >= now
/// - INV-EPOCH:        capability.epoch >= the host TrustedState min epoch (every chain node; v2, never the action)
/// - INV-VERSION:      every action, proof, consent and revocation is protocol v2 (else Deny before any other check)
/// - INV-SIGCHAIN:     every node in the chain has a valid ed25519 signature
/// - INV-ROOTSIG:      the chain root is verified against the caller-supplied root key
/// - INV-CANONICAL:    action.binding_hash == H(all other fields) before any processing
/// - INV-REVOCATION:   only root-signed v2 revocations held in the host TrustedState affect decisions
pub mod call_gate;
pub mod consent;
pub mod dag;
pub mod types;
pub(crate) mod engine;
#[cfg(test)]
mod tests;
#[cfg(test)]
mod hardening_tests;
#[cfg(test)]
mod consent_redteam;
#[cfg(test)]
mod protocol_v2_tests;
