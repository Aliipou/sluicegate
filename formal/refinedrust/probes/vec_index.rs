// D3 dag.rs: proof_at is the one place the bundle is indexed (`&all_proofs[i]`). The pinned stdlib has no Vec Index
// spec (stdlib/vec/src/lib.rs: the Index impls are commented out), so the harness marks proof_at only_spec; this probe
// records whether the frontend translates the indexing at all.
#[rr::verify]
fn probe(v: &Vec<u64>, i: usize) -> u64 {
    v[i]
}
