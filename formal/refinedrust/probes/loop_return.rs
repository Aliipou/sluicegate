// dag.rs: validate_chain's `loop { if depth > MAX { return Err } depth += 1; match .. { .. => return Ok(()), .. } }`.
#[rr::verify]
fn probe(n: u64) -> bool {
    let mut depth = 1usize;
    loop {
        let _ = #[rr::inv_vars("depth")] #[rr::ignore] ||{};
        if depth > 16 { return false; }
        depth += 1;
        if n == depth as u64 { return true; }
    }
}
