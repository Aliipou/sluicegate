//! LOCAL-ONLY API-shaped stand-in for ed25519-dalek 2: same re-export structure as the real crate
//! (`Signature` from `ed25519`, `SignatureError`/`Verifier` from `signature`); never executed.
pub use ed25519::{self, Signature};
pub use ed25519::signature::{Error as SignatureError, Verifier};
pub const PUBLIC_KEY_LENGTH: usize = 32;
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct VerifyingKey { b: [u8; 32] }
impl VerifyingKey {
    pub fn from_bytes(bytes: &[u8; PUBLIC_KEY_LENGTH]) -> Result<VerifyingKey, SignatureError> {
        if bytes[31] == 0xFF { Err(SignatureError::default()) } else { Ok(VerifyingKey { b: *bytes }) }
    }
}
impl Verifier<Signature> for VerifyingKey {
    fn verify(&self, _msg: &[u8], signature: &Signature) -> Result<(), SignatureError> {
        if self.b[0] == signature.r_bytes()[0] { Ok(()) } else { Err(SignatureError::default()) }
    }
}
