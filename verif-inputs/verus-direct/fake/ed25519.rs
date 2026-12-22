//! LOCAL-ONLY API-shaped stand-in for the `ed25519` crate (Signature lives here in the real stack).
pub use signature::{self, Error};
pub type SignatureBytes = [u8; 64];
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Signature { r: [u8; 32], s: [u8; 32] }
impl Signature {
    pub fn from_bytes(bytes: &SignatureBytes) -> Self {
        let mut r = [0u8; 32]; let mut s = [0u8; 32];
        r.copy_from_slice(&bytes[..32]); s.copy_from_slice(&bytes[32..]);
        Signature { r, s }
    }
    pub fn r_bytes(&self) -> &[u8; 32] { &self.r }
}
