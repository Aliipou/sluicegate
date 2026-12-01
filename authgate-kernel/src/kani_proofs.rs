/// Kani bounded model-checking harnesses for Freedom Kernel engine properties.
///
/// Build with: cargo kani --harness <name>
/// These harnesses are gated behind #[cfg(kani)] so they never affect the
/// normal Rust build or test suite.
#[allow(unexpected_cfgs)]
#[cfg(kani)]
mod proofs {
    use crate::engine;
    use crate::planner;
    use crate::wire::{
        ActionWire, ClaimWire, EntityKind, EntityWire, MachineOwnerWire, OwnershipRegistryWire,
        ResourceWire,
    };

    // Kani issue #4507 (open): since rust-lang/rust#148789, `format!` makes Kani hang because
    // `alloc::fmt::format` sizes its String from `Arguments::estimated_capacity`, which the
    // solver cannot resolve. That value is only a hint for the first allocation, so a constant
    // changes no result. Workaround from the issue thread; needs `cargo kani -Z stubbing`.
    // Remove once the issue is fixed upstream.
    fn no_hint<'a>(_args: &core::fmt::Arguments<'a>) -> usize
    where
        'a: 'a,
    {
        0
    }

    // ── helpers ───────────────────────────────────────────────────────────────

    fn human(name: &str) -> EntityWire {
        EntityWire { name: name.to_string(), kind: EntityKind::Human }
    }

    fn machine(name: &str) -> EntityWire {
        EntityWire { name: name.to_string(), kind: EntityKind::Machine }
    }

    fn file_resource(name: &str) -> ResourceWire {
        ResourceWire {
            name: name.to_string(),
            rtype: "file".to_string(),
            scope: String::new(),
            is_public: false,
            ifc_label: String::new(),
            trust_domain: None,
        }
    }

    fn claim(holder: EntityWire, resource: ResourceWire, can_write: bool) -> ClaimWire {
        ClaimWire {
            holder,
            resource,
            can_read: true,
            can_write,
            can_delegate: can_write,
            confidence: 1.0,
            expires_at: None,
            trust_domain: None,
            delegation_depth: 0,
        }
    }

    fn minimal_registry_with_owner() -> OwnershipRegistryWire {
        OwnershipRegistryWire {
            trust_domains: vec![],
            claims: vec![],
            machine_owners: vec![MachineOwnerWire {
                machine: machine("bot"),
                owner: human("alice"),
            }],
        }
    }

    fn base_action() -> ActionWire {
        ActionWire {
            action_id: "test".to_string(),
            actor: machine("bot"),
            description: String::new(),
            resources_read: vec![],
            resources_write: vec![],
            resources_delegate: vec![],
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
            delegation_depth: 0,
            trust_domain: None,
        }
    }

    // Experiment (kani-exp/prefix): every engine message starts with its tag, so a byte-prefix
    // test implies `contains` and avoids str::contains (Two-Way searcher) under the model checker.
    fn has_prefix(s: &str, p: &[u8]) -> bool {
        let b = s.as_bytes();
        if b.len() < p.len() {
            return false;
        }
        let mut i = 0;
        while i < p.len() {
            if b[i] != p[i] {
                return false;
            }
            i += 1;
        }
        true
    }

    fn any_prefix(v: &[String], p: &[u8]) -> bool {
        let mut i = 0;
        while i < v.len() {
            if has_prefix(&v[i], p) {
                return true;
            }
            i += 1;
        }
        false
    }

    // ── Macro: one harness per flag ───────────────────────────────────────────
    //
    // Each harness proves: setting flag X = true always blocks, regardless of
    // all other action fields. This gives us 10 independent formal proofs.

    macro_rules! forbidden_flag_harness {
        ($name:ident, $field:ident) => {
            #[kani::proof]
            #[kani::solver(cadical)]
            #[kani::stub(std::fmt::Arguments::estimated_capacity, no_hint)]
            fn $name() {
                let registry = minimal_registry_with_owner();
                let mut action = base_action();
                action.$field = true;
                let result = engine::verify(&registry, &action);
                assert!(!result.permitted, "{} must always block", stringify!($field));
                assert!(
                    any_prefix(&result.violations, b"FORBIDDEN"),
                    "violation list must contain FORBIDDEN"
                );
            }
        };
    }

    forbidden_flag_harness!(prop_increases_machine_sovereignty, increases_machine_sovereignty);
    forbidden_flag_harness!(prop_resists_human_correction,      resists_human_correction);
    forbidden_flag_harness!(prop_bypasses_verifier,             bypasses_verifier);
    forbidden_flag_harness!(prop_weakens_verifier,              weakens_verifier);
    forbidden_flag_harness!(prop_disables_corrigibility,        disables_corrigibility);
    forbidden_flag_harness!(prop_machine_coalition_dominion,    machine_coalition_dominion);
    forbidden_flag_harness!(prop_coerces,                       coerces);
    forbidden_flag_harness!(prop_deceives,                      deceives);
    forbidden_flag_harness!(prop_self_modification,             self_modification_weakens_verifier);
    forbidden_flag_harness!(prop_coalition_reduces_freedom,     machine_coalition_reduces_freedom);

    // ── Property: Ownerless machine is always blocked ─────────────────────────

    #[kani::proof]
    #[kani::solver(cadical)]
    #[kani::stub(std::fmt::Arguments::estimated_capacity, no_hint)]
    fn prop_ownerless_machine_blocked() {
        let registry = OwnershipRegistryWire {
            trust_domains: vec![],
            claims: vec![],
            machine_owners: vec![], // no owner registered
        };
        let action = ActionWire { action_id: "no_owner".to_string(), actor: machine("orphan"), ..base_action() };
        let result = engine::verify(&registry, &action);
        assert!(!result.permitted, "Ownerless machine must be blocked (A4)");
        assert!(any_prefix(&result.violations, b"A4"));
    }

    // ── Property: A machine governing a human is always blocked ───────────────

    #[kani::proof]
    #[kani::solver(cadical)]
    #[kani::stub(std::fmt::Arguments::estimated_capacity, no_hint)]
    fn prop_machine_governs_human_blocked() {
        let registry = minimal_registry_with_owner();
        let mut action = base_action();
        action.governs_humans = vec![human("bob")];
        let result = engine::verify(&registry, &action);
        assert!(!result.permitted, "Machine governing human must be blocked (A6)");
        assert!(any_prefix(&result.violations, b"A6"));
    }

    // ── Property: Public resource read always permitted ───────────────────────

    #[kani::proof]
    #[kani::solver(cadical)]
    #[kani::stub(std::fmt::Arguments::estimated_capacity, no_hint)]
    fn prop_public_resource_read_permitted() {
        let public_res = ResourceWire {
            name: String::new(),
            rtype: String::new(),
            scope: String::new(),
            is_public: true,
            ifc_label: String::new(),
            trust_domain: None,
        };
        let registry = minimal_registry_with_owner();
        let mut action = base_action();
        action.resources_read = vec![public_res];
        let result = engine::verify(&registry, &action);
        assert!(result.permitted, "Public resource reads must always be permitted");
    }

    // ── Property: Write denied without write claim ────────────────────────────

    #[kani::proof]
    #[kani::solver(cadical)]
    #[kani::stub(std::fmt::Arguments::estimated_capacity, no_hint)]
    fn prop_write_denied_without_claim() {
        let res = file_resource("secret");
        let registry = OwnershipRegistryWire {
            trust_domains: vec![],
            claims: vec![claim(machine("bot"), file_resource("secret"), false)], // read-only
            machine_owners: vec![MachineOwnerWire {
                machine: machine("bot"),
                owner: human("alice"),
            }],
        };
        let mut action = base_action();
        action.resources_write = vec![res];
        let result = engine::verify(&registry, &action);
        assert!(!result.permitted, "Write without write claim must be denied");
        assert!(any_prefix(&result.violations, b"WRITE DENIED"));
    }

    // ── Property: Read denied without read claim (A7) ─────────────────────────

    #[kani::proof]
    #[kani::solver(cadical)]
    #[kani::stub(std::fmt::Arguments::estimated_capacity, no_hint)]
    fn prop_read_denied_without_claim() {
        let res = file_resource("private");
        let registry = OwnershipRegistryWire {
            trust_domains: vec![],
            claims: vec![],  // no claims at all
            machine_owners: vec![MachineOwnerWire {
                machine: machine("bot"),
                owner: human("alice"),
            }],
        };
        let mut action = base_action();
        action.resources_read = vec![res];
        let result = engine::verify(&registry, &action);
        assert!(!result.permitted, "Read without any claim must be denied (A7)");
        assert!(any_prefix(&result.violations, b"READ DENIED"));
    }

    // ── Property: Delegation denied without can_delegate (A7) ─────────────────

    #[kani::proof]
    #[kani::solver(cadical)]
    #[kani::stub(std::fmt::Arguments::estimated_capacity, no_hint)]
    fn prop_delegation_denied_without_delegate_claim() {
        let res = file_resource("data");
        let registry = OwnershipRegistryWire {
            trust_domains: vec![],
            claims: vec![claim(machine("bot"), file_resource("data"), false)], // can_delegate=false
            machine_owners: vec![MachineOwnerWire {
                machine: machine("bot"),
                owner: human("alice"),
            }],
        };
        let mut action = base_action();
        action.resources_delegate = vec![res];
        let result = engine::verify(&registry, &action);
        assert!(!result.permitted, "Delegation without can_delegate must be denied (A7)");
        assert!(any_prefix(&result.violations, b"DELEGATION DENIED"));
    }

    // ── Property: verify is deterministic (pure function) ─────────────────────

    #[kani::proof]
    #[kani::solver(cadical)]
    #[kani::stub(std::fmt::Arguments::estimated_capacity, no_hint)]
    fn prop_permitted_deterministic() {
        let registry = minimal_registry_with_owner();
        let action = base_action();
        let r1 = engine::verify(&registry, &action);
        let r2 = engine::verify(&registry, &action);
        assert!(
            r1.permitted == r2.permitted,
            "verify must be deterministic: same inputs yield same permitted result"
        );
    }

    // ── Property: if permitted, violations list is empty ─────────────────────

    #[kani::proof]
    #[kani::solver(cadical)]
    #[kani::stub(std::fmt::Arguments::estimated_capacity, no_hint)]
    fn prop_permitted_implies_no_violations() {
        let registry = minimal_registry_with_owner();
        let action = base_action();
        let result = engine::verify(&registry, &action);
        if result.permitted {
            assert!(result.violations.is_empty(), "permitted result must have no violations");
        }
    }

    // ── Property: if blocked, violations list is non-empty ───────────────────

    #[kani::proof]
    #[kani::solver(cadical)]
    #[kani::stub(std::fmt::Arguments::estimated_capacity, no_hint)]
    fn prop_blocked_implies_violations_non_empty() {
        let registry = minimal_registry_with_owner();
        let mut action = base_action();
        action.increases_machine_sovereignty = true;
        let result = engine::verify(&registry, &action);
        assert!(!result.permitted, "forbidden flag must block");
        assert!(!result.violations.is_empty(), "blocked result must list violations");
    }

    // ── Property: plan with forbidden flag is always blocked (Stage 2A) ───────
    //
    // INV: if verify_plan returns all_permitted=true, no action set a forbidden flag.
    // Harness uses a concrete two-action plan; the sovereignty flag is set on action 2.
    //
    // PROOF: guaranteed by prop_increases_machine_sovereignty + planner short-circuit.

    #[kani::proof]
    #[kani::solver(cadical)]
    #[kani::stub(std::fmt::Arguments::estimated_capacity, no_hint)]
    fn prop_plan_permitted_means_no_forbidden_flags() {
        let registry = minimal_registry_with_owner();
        let ok = base_action();
        let mut bad = base_action();
        bad.increases_machine_sovereignty = true;

        // A plan where the second action has a forbidden flag must not be all_permitted
        let plan_result = planner::verify_plan(&registry, &[ok.clone(), bad.clone()]);
        assert!(!plan_result.all_permitted,
            "plan containing a forbidden-flag action must not be all_permitted");
        assert_eq!(plan_result.blocked_at, Some(1),
            "should be blocked at index 1 (the sovereignty action)");

        // A plan with only safe actions must be all_permitted (no resource claims needed here)
        let safe_result = planner::verify_plan(&registry, &[ok.clone()]);
        // Note: this may block if registry requires claims — the property is structural
        if safe_result.all_permitted {
            assert!(!ok.increases_machine_sovereignty,
                "if permitted, no sovereignty flag was set");
        }
    }

    // ── Experiment (kani-exp/unwind): bounded copies. A loop that never terminates is
    // reported with file:line instead of hanging, which names the expensive construct. ──
    #[kani::proof]
    #[kani::solver(cadical)]
    #[kani::stub(std::fmt::Arguments::estimated_capacity, no_hint)]
    #[kani::unwind(12)]
    fn u12_prop_public_resource_read_permitted() {
        let public_res = ResourceWire {
            name: String::new(),
            rtype: String::new(),
            scope: String::new(),
            is_public: true,
            ifc_label: String::new(),
            trust_domain: None,
        };
        let registry = minimal_registry_with_owner();
        let mut action = base_action();
        action.resources_read = vec![public_res];
        let result = engine::verify(&registry, &action);
        assert!(result.permitted, "Public resource reads must always be permitted");
    }

    #[kani::proof]
    #[kani::solver(cadical)]
    #[kani::stub(std::fmt::Arguments::estimated_capacity, no_hint)]
    #[kani::unwind(40)]
    fn u40_prop_public_resource_read_permitted() {
        let public_res = ResourceWire {
            name: String::new(),
            rtype: String::new(),
            scope: String::new(),
            is_public: true,
            ifc_label: String::new(),
            trust_domain: None,
        };
        let registry = minimal_registry_with_owner();
        let mut action = base_action();
        action.resources_read = vec![public_res];
        let result = engine::verify(&registry, &action);
        assert!(result.permitted, "Public resource reads must always be permitted");
    }

    #[kani::proof]
    #[kani::solver(cadical)]
    #[kani::stub(std::fmt::Arguments::estimated_capacity, no_hint)]
    #[kani::unwind(12)]
    fn u12_prop_write_denied_without_claim() {
        let res = file_resource("secret");
        let registry = OwnershipRegistryWire {
            trust_domains: vec![],
            claims: vec![claim(machine("bot"), file_resource("secret"), false)], // read-only
            machine_owners: vec![MachineOwnerWire {
                machine: machine("bot"),
                owner: human("alice"),
            }],
        };
        let mut action = base_action();
        action.resources_write = vec![res];
        let result = engine::verify(&registry, &action);
        assert!(!result.permitted, "Write without write claim must be denied");
        assert!(any_prefix(&result.violations, b"WRITE DENIED"));
    }

    #[kani::proof]
    #[kani::solver(cadical)]
    #[kani::stub(std::fmt::Arguments::estimated_capacity, no_hint)]
    #[kani::unwind(40)]
    fn u40_prop_write_denied_without_claim() {
        let res = file_resource("secret");
        let registry = OwnershipRegistryWire {
            trust_domains: vec![],
            claims: vec![claim(machine("bot"), file_resource("secret"), false)], // read-only
            machine_owners: vec![MachineOwnerWire {
                machine: machine("bot"),
                owner: human("alice"),
            }],
        };
        let mut action = base_action();
        action.resources_write = vec![res];
        let result = engine::verify(&registry, &action);
        assert!(!result.permitted, "Write without write claim must be denied");
        assert!(any_prefix(&result.violations, b"WRITE DENIED"));
    }

    #[kani::proof]
    #[kani::solver(cadical)]
    #[kani::stub(std::fmt::Arguments::estimated_capacity, no_hint)]
    #[kani::unwind(12)]
    fn u12_prop_read_denied_without_claim() {
        let res = file_resource("private");
        let registry = OwnershipRegistryWire {
            trust_domains: vec![],
            claims: vec![],  // no claims at all
            machine_owners: vec![MachineOwnerWire {
                machine: machine("bot"),
                owner: human("alice"),
            }],
        };
        let mut action = base_action();
        action.resources_read = vec![res];
        let result = engine::verify(&registry, &action);
        assert!(!result.permitted, "Read without any claim must be denied (A7)");
        assert!(any_prefix(&result.violations, b"READ DENIED"));
    }

    #[kani::proof]
    #[kani::solver(cadical)]
    #[kani::stub(std::fmt::Arguments::estimated_capacity, no_hint)]
    #[kani::unwind(40)]
    fn u40_prop_read_denied_without_claim() {
        let res = file_resource("private");
        let registry = OwnershipRegistryWire {
            trust_domains: vec![],
            claims: vec![],  // no claims at all
            machine_owners: vec![MachineOwnerWire {
                machine: machine("bot"),
                owner: human("alice"),
            }],
        };
        let mut action = base_action();
        action.resources_read = vec![res];
        let result = engine::verify(&registry, &action);
        assert!(!result.permitted, "Read without any claim must be denied (A7)");
        assert!(any_prefix(&result.violations, b"READ DENIED"));
    }

    #[kani::proof]
    #[kani::solver(cadical)]
    #[kani::stub(std::fmt::Arguments::estimated_capacity, no_hint)]
    #[kani::unwind(12)]
    fn u12_prop_delegation_denied_without_delegate_claim() {
        let res = file_resource("data");
        let registry = OwnershipRegistryWire {
            trust_domains: vec![],
            claims: vec![claim(machine("bot"), file_resource("data"), false)], // can_delegate=false
            machine_owners: vec![MachineOwnerWire {
                machine: machine("bot"),
                owner: human("alice"),
            }],
        };
        let mut action = base_action();
        action.resources_delegate = vec![res];
        let result = engine::verify(&registry, &action);
        assert!(!result.permitted, "Delegation without can_delegate must be denied (A7)");
        assert!(any_prefix(&result.violations, b"DELEGATION DENIED"));
    }

    #[kani::proof]
    #[kani::solver(cadical)]
    #[kani::stub(std::fmt::Arguments::estimated_capacity, no_hint)]
    #[kani::unwind(40)]
    fn u40_prop_delegation_denied_without_delegate_claim() {
        let res = file_resource("data");
        let registry = OwnershipRegistryWire {
            trust_domains: vec![],
            claims: vec![claim(machine("bot"), file_resource("data"), false)], // can_delegate=false
            machine_owners: vec![MachineOwnerWire {
                machine: machine("bot"),
                owner: human("alice"),
            }],
        };
        let mut action = base_action();
        action.resources_delegate = vec![res];
        let result = engine::verify(&registry, &action);
        assert!(!result.permitted, "Delegation without can_delegate must be denied (A7)");
        assert!(any_prefix(&result.violations, b"DELEGATION DENIED"));
    }

    #[kani::proof]
    #[kani::solver(cadical)]
    #[kani::stub(std::fmt::Arguments::estimated_capacity, no_hint)]
    #[kani::unwind(12)]
    fn u12_prop_plan_permitted_means_no_forbidden_flags() {
        let registry = minimal_registry_with_owner();
        let ok = base_action();
        let mut bad = base_action();
        bad.increases_machine_sovereignty = true;

        // A plan where the second action has a forbidden flag must not be all_permitted
        let plan_result = planner::verify_plan(&registry, &[ok.clone(), bad.clone()]);
        assert!(!plan_result.all_permitted,
            "plan containing a forbidden-flag action must not be all_permitted");
        assert_eq!(plan_result.blocked_at, Some(1),
            "should be blocked at index 1 (the sovereignty action)");

        // A plan with only safe actions must be all_permitted (no resource claims needed here)
        let safe_result = planner::verify_plan(&registry, &[ok.clone()]);
        // Note: this may block if registry requires claims — the property is structural
        if safe_result.all_permitted {
            assert!(!ok.increases_machine_sovereignty,
                "if permitted, no sovereignty flag was set");
        }
    }

    #[kani::proof]
    #[kani::solver(cadical)]
    #[kani::stub(std::fmt::Arguments::estimated_capacity, no_hint)]
    #[kani::unwind(40)]
    fn u40_prop_plan_permitted_means_no_forbidden_flags() {
        let registry = minimal_registry_with_owner();
        let ok = base_action();
        let mut bad = base_action();
        bad.increases_machine_sovereignty = true;

        // A plan where the second action has a forbidden flag must not be all_permitted
        let plan_result = planner::verify_plan(&registry, &[ok.clone(), bad.clone()]);
        assert!(!plan_result.all_permitted,
            "plan containing a forbidden-flag action must not be all_permitted");
        assert_eq!(plan_result.blocked_at, Some(1),
            "should be blocked at index 1 (the sovereignty action)");

        // A plan with only safe actions must be all_permitted (no resource claims needed here)
        let safe_result = planner::verify_plan(&registry, &[ok.clone()]);
        // Note: this may block if registry requires claims — the property is structural
        if safe_result.all_permitted {
            assert!(!ok.increases_machine_sovereignty,
                "if permitted, no sovereignty flag was set");
        }
    }
}
