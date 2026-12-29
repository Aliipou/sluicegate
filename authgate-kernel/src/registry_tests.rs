//! D-24: `revoke_cascading` follows delegation edges (claim provenance), transitively.

use super::*;

fn who(name: &str) -> EntityKey {
    EntityKey { name: name.to_string(), is_machine: name != "alice" }
}

fn db() -> ResourceKey {
    ResourceKey { name: "db".into(), rtype: "database_table".into(), scope: String::new(), is_public: false }
}

fn claim(holder: &str, can_delegate: bool) -> ClaimEntry {
    ClaimEntry {
        holder: who(holder),
        resource: db(),
        can_read: true,
        can_write: false,
        can_delegate,
        confidence: 1.0,
        expires_at: None,
        id: 0,
        parent: None,
    }
}

fn can_read(reg: &RegistryInner, name: &str) -> bool {
    reg.can_act(&who(name), &db(), crate::capability::Operation::Read).0
}

/// alice -> bob -> carol -> dave, each by delegation.
fn chain() -> RegistryInner {
    let mut reg = RegistryInner::new();
    reg.insert_claim(claim("alice", true));
    reg.delegate_claim(claim("bob", true), &who("alice")).unwrap();
    reg.delegate_claim(claim("carol", true), &who("bob")).unwrap();
    reg.delegate_claim(claim("dave", false), &who("carol")).unwrap();
    reg
}

#[test]
fn cascade_revokes_the_whole_downstream_chain() {
    let mut reg = chain();
    assert!(can_read(&reg, "dave"));
    assert_eq!(reg.revoke_cascading("alice"), 4);
    for p in ["alice", "bob", "carol", "dave"] {
        assert!(!can_read(&reg, p), "{p} still holds authority after cascading revocation");
    }
    assert!(reg.claims.is_empty());
}

#[test]
fn cascade_from_the_middle_keeps_upstream() {
    let mut reg = chain();
    assert_eq!(reg.revoke_cascading("bob"), 3);
    assert!(can_read(&reg, "alice"));
    for p in ["bob", "carol", "dave"] {
        assert!(!can_read(&reg, p));
    }
}

#[test]
fn independent_grant_of_a_delegatee_survives() {
    let mut reg = chain();
    // carol also holds a direct grant that does not derive from alice.
    reg.insert_claim(claim("carol", false));
    assert_eq!(reg.revoke_cascading("alice"), 4);
    assert!(can_read(&reg, "carol"), "independent grant must not be revoked");
    assert!(!can_read(&reg, "dave"));
}

#[test]
fn cascade_of_unknown_holder_revokes_nothing() {
    let mut reg = chain();
    assert_eq!(reg.revoke_cascading("mallory"), 0);
    assert_eq!(reg.claims.len(), 4);
}

#[test]
fn delegation_records_provenance_and_attenuation_still_holds() {
    let mut reg = chain();
    let parent_of = |reg: &RegistryInner, h: &str| {
        reg.claims.iter().find(|c| c.holder.name == h).and_then(|c| c.parent)
    };
    let id_of = |reg: &RegistryInner, h: &str| reg.claims.iter().find(|c| c.holder.name == h).map(|c| c.id);
    assert_eq!(parent_of(&reg, "alice"), None);
    assert_eq!(parent_of(&reg, "bob"), id_of(&reg, "alice"));
    assert_eq!(parent_of(&reg, "dave"), id_of(&reg, "carol"));
    // dave lacks the delegate right: cannot delegate further.
    assert!(reg.delegate_claim(claim("erin", false), &who("dave")).is_err());
    // write was never granted: cannot be delegated.
    let mut w = claim("erin", false);
    w.can_write = true;
    assert!(reg.delegate_claim(w, &who("carol")).is_err());
}
