//! METHODS-B: coverage-guided, INVARIANT-driven fuzzing of the public gate `CallGate::execute`
//! (engine::verify: actor filter, resource, required rights, revocations, chain validation).
//! Fails on any panic AND on any oracle violation; see verif/methods-b/oracle/chain_oracle.rs.
#![no_main]
use libfuzzer_sys::fuzz_target;

#[path = "../../oracle/chain_oracle.rs"]
mod chain_oracle;

fuzz_target!(|data: &[u8]| {
    if let Err(e) = chain_oracle::check_verify(data) {
        panic!("METHODS-B ORACLE VIOLATION: {e}");
    }
});
