//! RefinedRust harness for the SHIPPED tcb::dag (status/REFINEDRUST_DAG.md).
//! src/tcb/{types,dag}.rs are GENERATED in CI by formal/refinedrust/annotate.py from authgate-kernel/src/tcb/ by
//! INSERTING `#[rr::...]` lines only (annotate.py proves that deleting the inserted lines gives back the shipped
//! files byte for byte). The crypto crates are stand-ins: `extern crate self as ..` makes `ed25519_dalek::`,
//! `sha2::` and `subtle::` in the shipped files resolve to the items below, whose bodies are never verified (every
//! shipped function that calls them is `#[rr::only_spec]`, i.e. an assumed Oracle contract).
#![feature(register_tool)]
#![register_tool(rr)]
#![feature(custom_inner_attributes)]
#![feature(stmt_expr_attributes)]
#![allow(unused)]
#![rr::package("sg-dag-rr")]
#![rr::include("stdlib")]
#![rr::import("sluicegate.refinedrust", "Chain")]

extern crate self as ed25519_dalek;
extern crate self as sha2;
extern crate self as subtle;

// ---- ed25519_dalek / signature stand-ins (API shape only) ----
#[derive(Clone, Copy)]
pub struct VerifyingKey(pub [u8; 32]);
pub struct Signature(pub [u8; 64]);
pub struct SignatureError;
pub trait Verifier<S> {
    fn verify(&self, msg: &[u8], sig: &S) -> Result<(), SignatureError>;
}
impl Signature {
    #[rr::skip]
    pub fn from_bytes(b: &[u8; 64]) -> Signature {
        Signature(*b)
    }
}
impl VerifyingKey {
    #[rr::skip]
    pub fn from_bytes(b: &[u8; 32]) -> Result<VerifyingKey, SignatureError> {
        Ok(VerifyingKey(*b))
    }
}
impl Verifier<Signature> for VerifyingKey {
    #[rr::skip]
    fn verify(&self, _msg: &[u8], _sig: &Signature) -> Result<(), SignatureError> {
        Ok(())
    }
}

// ---- sha2 / digest stand-ins ----
pub struct Sha256;
pub struct Output(pub [u8; 32]);
impl From<Output> for [u8; 32] {
    #[rr::skip]
    fn from(o: Output) -> [u8; 32] {
        o.0
    }
}
pub trait Digest {
    fn new() -> Self;
    fn update(&mut self, data: impl AsRef<[u8]>);
    fn finalize(self) -> Output;
    fn digest(data: impl AsRef<[u8]>) -> Output;
}
impl Digest for Sha256 {
    #[rr::skip]
    fn new() -> Self {
        Sha256
    }
    #[rr::skip]
    fn update(&mut self, _data: impl AsRef<[u8]>) {}
    #[rr::skip]
    fn finalize(self) -> Output {
        Output([0; 32])
    }
    #[rr::skip]
    fn digest(_data: impl AsRef<[u8]>) -> Output {
        Output([0; 32])
    }
}

// ---- subtle stand-in ----
pub struct Choice(pub u8);
impl From<Choice> for bool {
    #[rr::skip]
    fn from(c: Choice) -> bool {
        c.0 == 1
    }
}
pub trait ConstantTimeEq {
    fn ct_eq(&self, other: &Self) -> Choice;
}
impl ConstantTimeEq for [u8; 32] {
    #[rr::skip]
    fn ct_eq(&self, other: &Self) -> Choice {
        Choice((self == other) as u8)
    }
}

pub mod tcb {
    pub mod consent {
        #[derive(Debug, Clone)]
        pub struct ConsentRecord;
        impl ConsentRecord {
            #[rr::skip]
            pub fn to_canonical_bytes(&self) -> Vec<u8> {
                Vec::new()
            }
        }
    }
    pub mod types; // generated: annotated copy of authgate-kernel/src/tcb/types.rs
    pub mod dag; // generated: annotated copy of authgate-kernel/src/tcb/dag.rs
}
