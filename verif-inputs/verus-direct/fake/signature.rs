//! LOCAL-ONLY API-shaped stand-in for the `signature` crate (as re-exported by ed25519-dalek 2).
#[derive(Debug, Default)]
pub struct Error { _p: () }
pub trait Verifier<S> {
    fn verify(&self, msg: &[u8], signature: &S) -> Result<(), Error>;
}
