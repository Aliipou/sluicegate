//! Human-readable text of `dag::ChainError` (owner decision D3, 2026-12-25). Diagnostics only: no check of the chain
//! walk depends on this file. The strings are exactly the `&'static str` reasons `validate_chain` returned before D3,
//! so `Decision::Deny { reason }` from `engine::verify` is unchanged for every caller (tests: `chain_error_text`).
//! Outside the Verus proof (`external`): it only maps an enum to a string literal.

use super::ChainError;
#[cfg(verus_keep_ghost)]
use vstd::prelude::*;

#[cfg_attr(verus_keep_ghost, verus_verify(external))]
impl ChainError {
    /// The pre-D3 reason string for this error.
    pub const fn as_str(self) -> &'static str {
        match self {
            ChainError::LeafHashMismatch => "leaf proof_hash does not match its content",
            ChainError::EpochTooOld => "delegation chain node epoch predates minimum required epoch",
            ChainError::Expired => "delegation chain node has expired",
            ChainError::RootSignatureInvalid => "root signature verification failed",
            ChainError::MalformedIssuerKey => "malformed issuer pubkey in proof",
            ChainError::IntermediateSignatureInvalid => "intermediate signature verification failed",
            ChainError::ParentNotFound => "parent proof not found in bundle",
            ChainError::ResourceMismatch => "delegation chain resource mismatch",
            ChainError::IssuerBindingMismatch => "issuer pubkey does not correspond to parent subject identity",
            ChainError::AttenuationViolation => "attenuation violation: child rights exceed parent",
            ChainError::ParentLacksDelegate => "delegation chain parent lacks the delegate right",
            ChainError::ExpiryWidening => "delegation chain child outlives its parent",
            ChainError::EpochRegression => "delegation chain child epoch predates its parent",
            ChainError::DepthLimitExceeded => "delegation chain depth limit exceeded",
        }
    }
}

#[cfg_attr(verus_keep_ghost, verus_verify(external))]
impl core::fmt::Display for ChainError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str(self.as_str())
    }
}

#[cfg_attr(verus_keep_ghost, verus_verify(external))]
impl std::error::Error for ChainError {}
