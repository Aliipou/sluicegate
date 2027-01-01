// dag.rs: `match delegated_signature_check(current) { Ok(()) => {} Err(e) => return Err(e) }` (with a non-str error).
#[rr::only_spec]
fn check(b: bool) -> Result<(), u8> { if b { Ok(()) } else { Err(1) } }
#[rr::verify]
fn probe(b: bool) -> Result<u8, u8> {
    match check(b) {
        Ok(()) => {}
        Err(e) => return Err(e),
    }
    Ok(0)
}
