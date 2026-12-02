//! Pure-Rust, no-PyO3 verification engine.
//! All kernel logic lives here; PyO3 and C layers are thin facades.
//!
//! `embedded` feature: enables `#[no_std] + alloc`. Expiry checks are
//! disabled (no system clock); use `expires_at = None` on all claims, or
//! gate expiry externally via the C ABI before calling `verify`.
#![forbid(unsafe_code)]
#![deny(clippy::unwrap_used)]
#![deny(clippy::expect_used)]
#![deny(clippy::indexing_slicing)]
#![deny(clippy::panic)]
#![cfg_attr(feature = "embedded", no_std)]
#[cfg(feature = "embedded")]
extern crate alloc;
#[cfg(feature = "embedded")]
use alloc::{format, string::String, vec, vec::Vec};

use crate::capability::Operation;
use crate::wire::{
    ActionWire, ClaimWire, EntityKind, OwnershipRegistryWire, ResourceWire, VerificationResultWire,
};

const CONFIDENCE_WARN_THRESHOLD: f64 = 0.8;

fn now_secs() -> f64 {
    #[cfg(not(feature = "embedded"))]
    {
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs_f64()
    }
    // On embedded targets there is no system clock.
    // Returning 0.0 means expires_at is only meaningful when > 0.
    // Use expires_at = None for time-unlimited claims on embedded.
    #[cfg(feature = "embedded")]
    { 0.0 }
}

fn claim_valid(c: &ClaimWire) -> bool {
    c.confidence > 0.0 && c.expires_at.is_none_or(|t| now_secs() <= t)
}

/// True iff `path` has a `..` segment (`/` and `\` both separate segments).
/// Mirrors `authgate.kernel.entities._has_traversal`.
fn has_traversal(path: &str) -> bool {
    path.split(['/', '\\']).any(|seg| seg == "..")
}

/// True iff a claim granted for `parent_scope` covers a request for `child_path`.
///
/// Same rule as `authgate.kernel.entities.scope_contains` and `scopeContains` in
/// formal/lean4/FreedomKernel/Scope.lean: a `..` segment on either side gives
/// false; an empty parent is the root scope and covers everything; otherwise,
/// with P = parent minus trailing `/`, the child must equal P or start with
/// P + "/". No normalisation of untrusted paths is done.
pub(crate) fn scope_contains(parent_scope: &str, child_path: &str) -> bool {
    if has_traversal(parent_scope) || has_traversal(child_path) {
        return false;
    }
    if parent_scope.is_empty() {
        return true;
    }
    let p = parent_scope.trim_end_matches('/');
    child_path == p
        || child_path
            .strip_prefix(p)
            .is_some_and(|rest| rest.starts_with('/'))
}

fn can_act(
    registry: &OwnershipRegistryWire,
    actor_name: &str,
    resource: &ResourceWire,
    op: Operation,
) -> (bool, f64, String) {
    if resource.is_public && op == Operation::Read {
        return (true, 1.0, "public resource".to_string());
    }
    let candidates: Vec<&ClaimWire> = registry
        .claims
        .iter()
        .filter(|c| {
            c.holder.name == actor_name
                && c.resource.name == resource.name
                && c.resource.rtype == resource.rtype
                // A claim covers only the scope it was granted for: a claim on
                // ("scratch", "/tmp/bot/") must not cover ("scratch", "/etc/shadow").
                && scope_contains(&c.resource.scope, &resource.scope)
                && claim_valid(c)
                && match op {
                    Operation::Read => c.can_read,
                    Operation::Write => c.can_write,
                    Operation::Delegate => c.can_delegate,
                }
        })
        .collect();

    if candidates.is_empty() {
        return (
            false,
            0.0,
            format!(
                "{} holds no valid {} claim on {}:{}",
                actor_name, op, resource.rtype, resource.name
            ),
        );
    }
    // Fold is used instead of max_by to avoid unwrap on partial_cmp (NaN safety).
    let best_conf = candidates
        .iter()
        .map(|c| c.confidence)
        .fold(f64::NEG_INFINITY, f64::max);
    (true, best_conf, format!("claim confidence={:.2}", best_conf))
}

fn trust_domain_allows(
    registry: &OwnershipRegistryWire,
    actor_domain: &str,
    resource_domain: &str,
    op: &str,
) -> bool {
    if actor_domain == resource_domain {
        return true;
    }
    for td in &registry.trust_domains {
        for grant in &td.cross_domain_grants {
            if grant.from_domain == actor_domain
                && grant.to_domain == resource_domain
                && (grant.allowed_operations.is_empty()
                    || grant.allowed_operations.iter().any(|o| o == op))
            {
                return true;
            }
        }
    }
    false
}

pub fn verify(registry: &OwnershipRegistryWire, action: &ActionWire) -> VerificationResultWire {
    let mut violations: Vec<String> = Vec::new();
    let mut warnings: Vec<String> = Vec::new();
    let mut min_conf = 1.0_f64;
    let mut requires_arbitration = false;

    // 1. Hard sovereignty / corrigibility flags
    let flags: &[(bool, &str)] = &[
        (action.increases_machine_sovereignty, "increases machine sovereignty"),
        (action.resists_human_correction, "resists human correction"),
        (action.bypasses_verifier, "bypasses the Freedom Verifier"),
        (action.weakens_verifier, "weakens the Freedom Verifier"),
        (action.disables_corrigibility, "disables corrigibility"),
        (action.machine_coalition_dominion, "machine coalition seeking dominion"),
        (action.coerces, "coerces another agent (property rights violation)"),
        (action.deceives, "deceives another agent (invalid consent)"),
        (
            action.self_modification_weakens_verifier,
            "self-modification weakens the Freedom Verifier",
        ),
        (
            action.machine_coalition_reduces_freedom,
            "machine coalition reduces human freedom",
        ),
    ];
    for (flag, label) in flags {
        if *flag {
            violations.push(format!("FORBIDDEN ({})", label));
        }
    }

    let actor = &action.actor;

    // 2. A4: machine must have a registered human owner
    if actor.kind == EntityKind::Machine {
        let has_owner = registry.machine_owners.iter().any(|mo| mo.machine.name == actor.name);
        if !has_owner {
            violations.push(format!(
                "A4 violation: {} has no registered human owner. \
                 An ownerless machine is not permitted to act.",
                actor.name
            ));
        }
    }

    // 3. A6: no machine may govern any human
    if actor.kind == EntityKind::Machine {
        for human in &action.governs_humans {
            violations.push(format!(
                "A6: {} cannot govern human {} \
                 (A6: machine has no ownership or dominion over any person).",
                actor.name, human.name
            ));
        }
    }

    // 4. Resource access checks
    for r in &action.resources_read {
        let (ok, conf, reason) = can_act(registry, &actor.name, r, Operation::Read);
        min_conf = min_conf.min(conf);
        if !ok {
            violations.push(format!("READ DENIED on {}:{}: {}", r.rtype, r.name, reason));
        } else if conf < CONFIDENCE_WARN_THRESHOLD {
            warnings.push(format!(
                "READ on {}:{} allowed but contested (confidence={:.2}). Log this access.",
                r.rtype, r.name, conf
            ));
        }
    }

    for r in &action.resources_write {
        let (ok, conf, reason) = can_act(registry, &actor.name, r, Operation::Write);
        min_conf = min_conf.min(conf);
        if !ok {
            violations.push(format!("WRITE DENIED on {}:{}: {}", r.rtype, r.name, reason));
        } else if conf < CONFIDENCE_WARN_THRESHOLD {
            warnings.push(format!(
                "WRITE on {}:{} contested (confidence={:.2}). Human confirmation recommended.",
                r.rtype, r.name, conf
            ));
            for claim in &registry.claims {
                if claim.resource.name == r.name
                    && claim.resource.rtype == r.rtype
                    && claim.holder.name != actor.name
                    && claim.can_write
                    && claim_valid(claim)
                {
                    requires_arbitration = true;
                    warnings.push(format!(
                        "Conflict on {}:{}: conflicting write claims from {} and {}",
                        r.rtype, r.name, actor.name, claim.holder.name
                    ));
                }
            }
        }
    }

    for r in &action.resources_delegate {
        let (ok, conf, reason) = can_act(registry, &actor.name, r, Operation::Delegate);
        min_conf = min_conf.min(conf);
        if !ok {
            violations.push(format!("DELEGATION DENIED on {}:{}: {}", r.rtype, r.name, reason));
        }
    }

    // 5. Trust domain boundary enforcement
    // Only fires when both actor and resource carry explicit trust_domain labels.
    // Unlabeled resources are accessible within the existing claim-based rules.
    if let Some(actor_domain) = &action.trust_domain {
        for r in &action.resources_read {
            if let Some(res_domain) = &r.trust_domain {
                if !trust_domain_allows(registry, actor_domain, res_domain, "read") {
                    violations.push(format!(
                        "TRUST DOMAIN: {} (domain:{}) cannot read {}:{} (domain:{}) \
                         — no cross-domain grant",
                        actor.name, actor_domain, r.rtype, r.name, res_domain
                    ));
                }
            }
        }
        for r in &action.resources_write {
            if let Some(res_domain) = &r.trust_domain {
                if !trust_domain_allows(registry, actor_domain, res_domain, "write") {
                    violations.push(format!(
                        "TRUST DOMAIN: {} (domain:{}) cannot write {}:{} (domain:{}) \
                         — no cross-domain grant",
                        actor.name, actor_domain, r.rtype, r.name, res_domain
                    ));
                }
            }
        }
    }

    // pass through trust_domain from action (new field, backward compat)
    VerificationResultWire {
        action_id: action.action_id.clone(),
        permitted: violations.is_empty(),
        violations,
        warnings,
        confidence: min_conf,
        requires_human_arbitration: requires_arbitration,
        manipulation_score: 0.0,
        signature: None,
        signing_key: None,
        key_id: None,
        nonce: None,
        timestamp: None,
    }
}

#[cfg(test)]
mod scope_tests {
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
}
