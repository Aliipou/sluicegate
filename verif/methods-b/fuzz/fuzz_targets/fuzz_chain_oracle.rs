//! METHODS-B: coverage-guided, INVARIANT-driven fuzzing of `tcb::dag::validate_chain`.
//! Fails on any panic AND on any oracle violation (INVARIANT / DIFFERENTIAL / MUTATION); see
//! verif/methods-b/oracle/chain_oracle.rs. Every finding replays in `cargo test` via
//! authgate-kernel/tests/methods_b_chain_props.rs (same oracle file).
#![no_main]
use libfuzzer_sys::fuzz_target;

#[path = "../../oracle/chain_oracle.rs"]
mod chain_oracle;

fuzz_target!(|data: &[u8]| {
    if let Err(e) = chain_oracle::check_chain(data) {
        panic!("METHODS-B ORACLE VIOLATION: {e}");
    }
});
