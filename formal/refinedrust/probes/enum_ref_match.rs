// dag.rs: `match &current.issuer { IssuerRef::Root => .., IssuerRef::Delegated { parent_hash } => .. }`.
enum Issuer { Root, Delegated { parent_hash: [u8; 4] } }
#[rr::verify]
fn probe(e: &Issuer) -> u8 {
    match e {
        Issuer::Root => 0,
        Issuer::Delegated { parent_hash } => parent_hash[0],
    }
}
