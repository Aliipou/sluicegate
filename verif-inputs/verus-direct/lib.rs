// LOCAL Verus harness (status/VERUS_DIRECT.md). Mounts the SHIPPED product files byte-for-byte; only
// `consent::ConsentRecord` and the external crates (fake/*.rs, API-shaped, crypto is uninterpreted in the
// proof) are stand-ins. CI runs Verus on the real crate instead: scripts/verus_dag.sh.
#![cfg_attr(verus_keep_ghost, feature(proc_macro_hygiene))]
#![allow(unused)]
pub mod tcb {
    pub mod consent {
        #[derive(Debug, Clone)]
        pub struct ConsentRecord;
        impl ConsentRecord {
            pub fn to_canonical_bytes(&self) -> Vec<u8> {
                Vec::new()
            }
        }
    }
    #[path = "../../../authgate-kernel/src/tcb/types.rs"]
    pub mod types;
    #[path = "../../../authgate-kernel/src/tcb/dag.rs"]
    pub mod dag;
}
