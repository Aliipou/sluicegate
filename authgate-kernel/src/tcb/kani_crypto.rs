//! Deterministic crypto STUBS used ONLY under `cfg(kani)` (see dag.rs). They let Kani check the
//! control flow of the real `validate_chain`; they are NOT cryptography and are never built otherwise.
//!   * signature validity is the deterministic relation  key[0] == signature[0];
//!   * a public key is "malformed" iff its last byte is 0xFF;
//!   * SHA-256 is the IDEAL hash: the identity on 32-byte inputs (injective), matching the Iris model's
//!     `issuer_key = subject(parent)` binding.
//! Soundness results proven against these stubs are about validate_chain's logic given ANY oracle of
//! this shape; they say nothing about Ed25519/SHA-256 themselves.

#[derive(Clone, Copy)]
pub struct Signature(pub [u8; 64]);
impl Signature {
    pub fn from_bytes(b: &[u8; 64]) -> Self {
        Signature(*b)
    }
}

#[derive(Clone, Copy)]
pub struct VerifyingKey(pub [u8; 32]);

pub fn key_wellformed(b: &[u8; 32]) -> bool {
    b[31] != 0xFF
}
pub fn sig_valid(k: &VerifyingKey, s: &Signature) -> bool {
    k.0[0] == s.0[0]
}

impl VerifyingKey {
    pub fn from_bytes(b: &[u8; 32]) -> Result<Self, ()> {
        if key_wellformed(b) {
            Ok(VerifyingKey(*b))
        } else {
            Err(())
        }
    }
}

pub trait Verifier {
    fn verify(&self, msg: &[u8], sig: &Signature) -> Result<(), ()>;
}
impl Verifier for VerifyingKey {
    fn verify(&self, _msg: &[u8], sig: &Signature) -> Result<(), ()> {
        if sig_valid(self, sig) {
            Ok(())
        } else {
            Err(())
        }
    }
}

pub struct Out(pub [u8; 32]);
impl From<Out> for [u8; 32] {
    fn from(o: Out) -> [u8; 32] {
        o.0
    }
}
pub trait Digest {
    fn digest(data: impl AsRef<[u8]>) -> Out;
}
pub struct Sha256;
impl Digest for Sha256 {
    fn digest(data: impl AsRef<[u8]>) -> Out {
        let mut o = [0u8; 32];
        o.copy_from_slice(&data.as_ref()[..32]);
        Out(o)
    }
}
