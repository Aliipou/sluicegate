// dag.rs: every fallible function returns Result<_, &'static str> and builds Err("...") from string literals.
#[rr::verify]
fn probe(b: bool) -> Result<(), &'static str> {
    if b { Ok(()) } else { Err("denied") }
}
