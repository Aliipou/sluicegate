// D3 dag.rs: errors are a fieldless enum (ChainError) instead of &'static str.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum E {
    A,
    B,
}
#[rr::verify]
fn probe(b: bool, c: bool) -> Result<(), E> {
    if b { Ok(()) } else if c { Err(E::A) } else { Err(E::B) }
}
