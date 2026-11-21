//! Verification model of authgate-kernel/src/tcb/dag.rs `validate_chain`.
//!
//! WHAT THIS IS: a hand-written, dependency-free copy of the chain-walk control flow,
//! with the same check order as dag.rs. It is NOT the production function.
//! ABSTRACTIONS (each is a gap between this model and dag.rs):
//!  * Ed25519 verification and the SHA-256 issuer binding are the Bool fields
//!    `sig_ok` / `binds_parent` (same abstraction as Lean Chain.lean).
//!  * 32-byte hashes are `u32` ids; parent lookup is `find` by `proof_hash == parent` over the
//!    bundle, as in dag.rs (cycles are possible and are stopped only by the depth bound).
//!  * `signing_message`, `Vec`, `Result<(), &'static str>` error texts are collapsed to `Err(E)`.

pub const MAX_CHAIN_DEPTH: usize = 16;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Issuer {
    Root,
    Delegated { parent: u32 },
}

#[derive(Clone, Copy, Debug)]
pub struct Node {
    pub id: u32,
    pub resource: u32,
    pub rights: u64,
    pub epoch: u64,
    pub issuer: Issuer,
    pub sig_ok: bool,
    pub binds_parent: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum E {
    Depth,
    Epoch,
    Sig,
    ParentMissing,
    Resource,
    Binding,
    Attenuation,
}

/// Index of the first node in `all` with the given id.
pub fn find(all: &[Node], id: u32) -> Option<usize> {
    let mut i = 0;
    while i < all.len() {
        if all[i].id == id {
            return Some(i);
        }
        i += 1;
    }
    None
}

/// Same control flow as dag.rs `validate_chain`; returns the number of hops on success.
pub fn validate(leaf: &Node, all: &[Node], min_epoch: u64) -> Result<usize, E> {
    let mut current = *leaf;
    let mut depth = 0usize;
    loop {
        if depth > MAX_CHAIN_DEPTH {
            return Err(E::Depth);
        }
        depth += 1;
        if current.epoch < min_epoch {
            return Err(E::Epoch);
        }
        if !current.sig_ok {
            return Err(E::Sig);
        }
        match current.issuer {
            Issuer::Root => return Ok(depth - 1),
            Issuer::Delegated { parent } => {
                let pi = match find(all, parent) {
                    Some(i) => i,
                    None => return Err(E::ParentMissing),
                };
                let p = all[pi];
                if current.resource != p.resource {
                    return Err(E::Resource);
                }
                if !current.binds_parent {
                    return Err(E::Binding);
                }
                if current.rights & !p.rights != 0 {
                    return Err(E::Attenuation);
                }
                current = p;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn n(id: u32, issuer: Issuer, rights: u64) -> Node {
        Node { id, resource: 7, rights, epoch: 5, issuer, sig_ok: true, binds_parent: true }
    }
    #[test]
    fn root_ok() {
        let r = n(1, Issuer::Root, 0b11);
        assert_eq!(validate(&r, &[r], 5), Ok(0));
    }
    #[test]
    fn two_level_ok() {
        let r = n(1, Issuer::Root, 0b111);
        let c = n(2, Issuer::Delegated { parent: 1 }, 0b011);
        assert_eq!(validate(&c, &[r, c], 5), Ok(1));
    }
    #[test]
    fn attenuation_rejected() {
        let r = n(1, Issuer::Root, 0b001);
        let c = n(2, Issuer::Delegated { parent: 1 }, 0b011);
        assert_eq!(validate(&c, &[r, c], 5), Err(E::Attenuation));
    }
    #[test]
    fn stale_intermediate_rejected() {
        let mut r = n(1, Issuer::Root, 0b11);
        r.epoch = 4;
        let c = n(2, Issuer::Delegated { parent: 1 }, 0b01);
        assert_eq!(validate(&c, &[r, c], 5), Err(E::Epoch));
    }
    #[test]
    fn resource_mismatch_rejected() {
        let r = n(1, Issuer::Root, 0b11);
        let mut c = n(2, Issuer::Delegated { parent: 1 }, 0b01);
        c.resource = 8;
        assert_eq!(validate(&c, &[r, c], 5), Err(E::Resource));
    }
    #[test]
    fn cycle_hits_depth_bound() {
        let a = n(1, Issuer::Delegated { parent: 2 }, 1);
        let b = n(2, Issuer::Delegated { parent: 1 }, 1);
        assert_eq!(validate(&a, &[a, b], 5), Err(E::Depth));
    }
    #[test]
    fn missing_parent_rejected() {
        let c = n(2, Issuer::Delegated { parent: 9 }, 1);
        assert_eq!(validate(&c, &[c], 5), Err(E::ParentMissing));
    }
}
