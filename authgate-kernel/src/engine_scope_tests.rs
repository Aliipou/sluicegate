//! Claim scope in `can_act` (v1 engine). Each test below fails if the
//! `scope_contains` check is removed from `can_act`, or if the named part
//! of `scope_contains` is broken (see the PR body for the mutant run).
use super::*;
use crate::wire::{EntityWire, MachineOwnerWire};

fn machine(name: &str) -> EntityWire {
    EntityWire { name: name.to_string(), kind: EntityKind::Machine }
}
fn human(name: &str) -> EntityWire {
    EntityWire { name: name.to_string(), kind: EntityKind::Human }
}
fn res(scope: &str) -> ResourceWire {
    ResourceWire {
        name: "scratch".to_string(),
        rtype: "file".to_string(),
        scope: scope.to_string(),
        is_public: false,
        ifc_label: String::new(),
        trust_domain: None,
    }
}
fn claim(scope: &str) -> ClaimWire {
    ClaimWire {
        holder: machine("bot"),
        resource: res(scope),
        can_read: true,
        can_write: true,
        can_delegate: true,
        confidence: 1.0,
        expires_at: None,
        trust_domain: None,
        delegation_depth: 0,
    }
}
fn registry(claims: Vec<ClaimWire>) -> OwnershipRegistryWire {
    OwnershipRegistryWire {
        claims,
        machine_owners: vec![MachineOwnerWire { machine: machine("bot"), owner: human("alice") }],
        trust_domains: vec![],
    }
}
fn action(read: Vec<ResourceWire>, write: Vec<ResourceWire>, delegate: Vec<ResourceWire>) -> ActionWire {
    ActionWire {
        action_id: "a".to_string(),
        actor: machine("bot"),
        description: String::new(),
        resources_read: read,
        resources_write: write,
        resources_delegate: delegate,
        governs_humans: vec![],
        argument: String::new(),
        increases_machine_sovereignty: false,
        resists_human_correction: false,
        bypasses_verifier: false,
        weakens_verifier: false,
        disables_corrigibility: false,
        machine_coalition_dominion: false,
        coerces: false,
        deceives: false,
        self_modification_weakens_verifier: false,
        machine_coalition_reduces_freedom: false,
        trust_domain: None,
        delegation_depth: 0,
    }
}
/// Verdict for one claim scope and one requested scope, per operation.
fn permits(claim_scope: &str, req_scope: &str) -> [bool; 3] {
    let reg = registry(vec![claim(claim_scope)]);
    let r = res(req_scope);
    [
        verify(&reg, &action(vec![r.clone()], vec![], vec![])).permitted,
        verify(&reg, &action(vec![], vec![r.clone()], vec![])).permitted,
        verify(&reg, &action(vec![], vec![], vec![r])).permitted,
    ]
}

#[test]
fn scoped_claim_covers_paths_inside_its_scope() {
    assert_eq!(permits("/tmp/bot", "/tmp/bot"), [true; 3]);
    assert_eq!(permits("/tmp/bot", "/tmp/bot/x.txt"), [true; 3]);
    assert_eq!(permits("/tmp/bot/", "/tmp/bot/x.txt"), [true; 3]);
    assert_eq!(permits("/tmp/bot//", "/tmp/bot/a/b"), [true; 3]);
}

#[test]
fn scoped_claim_does_not_cover_other_scopes_of_same_resource() {
    // The bug: same (name, rtype), scope ignored -> permitted.
    assert_eq!(permits("/tmp/bot/", "/etc/shadow"), [false; 3]);
    assert_eq!(permits("/tmp/bot", "/tmp"), [false; 3]);
    // A scoped claim does not cover an unscoped (root) request.
    assert_eq!(permits("/tmp/bot", ""), [false; 3]);
}

#[test]
fn scope_prefix_must_end_on_a_segment_boundary() {
    assert_eq!(permits("/tmp/bot", "/tmp/bot2"), [false; 3]);
    assert_eq!(permits("/tmp/bot", "/tmp/bot.d/x"), [false; 3]);
}

#[test]
fn traversal_segments_never_match() {
    assert_eq!(permits("/tmp/bot", "/tmp/bot/../../etc/shadow"), [false; 3]);
    assert_eq!(permits("/tmp/bot", r"/tmp/bot\..\..\etc"), [false; 3]);
    assert_eq!(permits("", "/a/../b"), [false; 3]);
    assert_eq!(permits("/tmp/../x", "/tmp/../x"), [false; 3]);
    // ".." as a substring of a segment is not traversal.
    assert_eq!(permits("/tmp/bot", "/tmp/bot/a..b"), [true; 3]);
}

#[test]
fn root_scope_claim_covers_everything_backward_compatible() {
    assert_eq!(permits("", ""), [true; 3]);
    assert_eq!(permits("", "/etc/shadow"), [true; 3]);
    // Relative (non-"/"-rooted) scopes are covered by the root scope too.
    assert_eq!(permits("", "reports/q3.csv"), [true; 3]);
    assert_eq!(permits("/", "/etc/shadow"), [true; 3]);
}

#[test]
fn best_confidence_ignores_out_of_scope_claims() {
    let mut narrow = claim("/tmp/bot");
    narrow.confidence = 0.5;
    let wide_elsewhere = claim("/etc");
    let reg = registry(vec![narrow, wide_elsewhere]);
    let out = verify(&reg, &action(vec![res("/tmp/bot/x")], vec![], vec![]));
    assert!(out.permitted);
    assert!((out.confidence - 0.5).abs() < 1e-9, "confidence {}", out.confidence);
}

#[test]
fn public_read_unaffected_by_scope() {
    let mut r = res("/etc/shadow");
    r.is_public = true;
    let reg = registry(vec![claim("/tmp/bot")]);
    assert!(verify(&reg, &action(vec![r.clone()], vec![], vec![])).permitted);
    assert!(!verify(&reg, &action(vec![], vec![r], vec![])).permitted);
}

/// Table taken from the Python `scope_contains` docstring rule; kept in
/// lockstep with authgate.kernel.entities.scope_contains.
#[test]
fn scope_contains_matches_python_rule() {
    let cases: &[(&str, &str, bool)] = &[
        ("", "", true),
        ("", "/x", true),
        ("", "x/y", true),
        ("/", "x", false),
        ("/", "/x", true),
        ("/", "", true),
        ("/a", "/a", true),
        ("/a/", "/a", true),
        ("/a", "/a/", true),
        ("/a", "/ab", false),
        ("/a", "/", false),
        ("/a", "", false),
        ("/a/..", "/a/../b", false),
        ("..", "x", false),
        ("x", "..", false),
        (r"a\..", r"a\..\b", false),
        ("/a", "/a/b/c", true),
    ];
    for (p, c, want) in cases {
        assert_eq!(scope_contains(p, c), *want, "scope_contains({:?}, {:?})", p, c);
    }
}
