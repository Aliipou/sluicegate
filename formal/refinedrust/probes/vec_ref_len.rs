// D3 dag.rs: validate_chain / check_node / find_parent take the bundle as &Vec<CapabilityProof> and loop on len().
#[rr::verify]
fn probe(v: &Vec<u64>) -> usize {
    v.len()
}
