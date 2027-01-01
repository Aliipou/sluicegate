// LOCAL Verus harness (status/VERUS_DIRECT.md, status/VERUS_ENGINE.md). Mounts the SHIPPED product files
// byte-for-byte (tcb/{consent,types,dag,engine,call_gate}.rs); only the external crates (fake/*.rs, API-shaped, crypto is uninterpreted in the
// proof) are stand-ins. CI runs Verus on the real crate instead: scripts/verus_dag.sh.
#![cfg_attr(verus_keep_ghost, feature(proc_macro_hygiene))]
#![allow(unused)]
pub mod tcb {
    #[path = "../../../authgate-kernel/src/tcb/consent.rs"]
    pub mod consent;
    #[path = "../../../authgate-kernel/src/tcb/types.rs"]
    pub mod types;
    #[path = "../../../authgate-kernel/src/tcb/dag.rs"]
    pub mod dag;
    #[path = "../../../authgate-kernel/src/tcb/engine.rs"]
    pub mod engine;
    #[path = "../../../authgate-kernel/src/tcb/call_gate.rs"]
    pub mod call_gate;
}
