// dag.rs: `&all_proofs[i]` behind a `while i < all_proofs.len()` guard.
#[rr::verify]
fn probe(s: &[u64]) -> u64 {
    let mut i = 0usize;
    while i < s.len() {
        let _ = #[rr::inv_vars("i")] #[rr::ignore] ||{};
        if s[i] == 7 { return s[i]; }
        i += 1;
    }
    0
}
