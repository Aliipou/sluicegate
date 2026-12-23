// dag.rs: validate_chain / check_node / find_parent take the bundle as &[CapabilityProof].
#[rr::verify]
fn probe(s: &[u64]) -> usize {
    s.len()
}
