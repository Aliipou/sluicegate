// dag.rs: `p.proof_hash == *parent_hash`, `current.resource_hash != parent.resource_hash` on [u8; 32].
#[rr::verify]
fn probe(a: &[u8; 32], b: &[u8; 32]) -> bool {
    *a == *b
}
