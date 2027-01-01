// dag.rs: attenuation `(current.rights & !parent.rights) != 0`, delegate bit `(parent.rights & RIGHT_DELEGATE) == 0`.
#[rr::verify]
fn probe(c: u64, p: u64) -> bool {
    (c & !p) != 0 && (p & 0b100) == 0
}
