-- formal/aeneas-real/ChainRulesReal.lean
-- The per-rule statements of ChainRules.lean, carried over to the Aeneas translation of the real `validate_chain`.
-- `validate_chain_complete` (Refinement.lean) gives "returns, with the model's verdict"; `chainOk_iff_path` gives the
-- meaning of that verdict. Together: the extracted code returns `Ok(())` exactly when a chain obeys every rule.
--
-- Crypto stays an unconstrained parameter (`oracle rk`), as in Refinement.lean.
import AuthgateKernel.Refinement
import ChainRules

open Aeneas Aeneas.Std Result
open FreedomKernel.Chain FreedomKernel.ChainBundle FreedomKernel.ChainRules

namespace authgate_kernel.refine
open authgate_kernel

/-- Every rule, on the inputs of the real function. -/
def ChainRulesHold (leaf : CP) (all : Slice CP) (rk : VK) (m now : Std.U64) : Prop :=
  (oracle rk).contentOk (absP leaf) = true ∧
    ∃ ns, ChainPath (oracle rk) (all.val.map absP) m.val now.val (absP leaf) ns ∧ ns.length ≤ MAX_CHAIN_DEPTH + 1

/-- The extracted `validate_chain` returns `Ok(())` exactly when every rule holds. -/
theorem validate_chain_ok_iff (leaf : CP) (all : Slice CP) (rk : VK) (m now : Std.U64) :
    tcb.dag.validate_chain leaf all rk m now = ok (.Ok ()) ↔ ChainRulesHold leaf all rk m now := by
  have key : chainOk (oracle rk) (all.val.map absP) m.val now.val (absP leaf) = true ↔
      ChainRulesHold leaf all rk m now :=
    chainOk_iff_path (oracle rk) (all.val.map absP) m.val now.val (absP leaf)
  constructor
  · intro h
    have hr := validate_chain_refines leaf all rk m now _ h
    exact key.mp hr.symm
  · intro h
    have hc := key.mpr h
    obtain ⟨v, hv, hvv⟩ := validate_chain_complete leaf all rk m now
    rw [hc] at hvv
    cases v with
    | Ok u => cases u; exact hv
    | Err e => simp [verdict] at hvv

/-- Deny by default: whenever some rule fails, the function returns an error (it never panics or loops). -/
theorem validate_chain_denies_otherwise (leaf : CP) (all : Slice CP) (rk : VK) (m now : Std.U64)
    (h : ¬ ChainRulesHold leaf all rk m now) :
    ∃ e, tcb.dag.validate_chain leaf all rk m now = ok (.Err e) := by
  obtain ⟨v, hv, _⟩ := validate_chain_complete leaf all rk m now
  cases v with
  | Ok u =>
    cases u
    exact absurd ((validate_chain_ok_iff leaf all rk m now).mp hv) h
  | Err e => exact ⟨e, hv⟩

/-- What `Ok(())` guarantees about every node and every parent. Every parent `n` is a proof `q` from the caller's
    bundle that hashes to its stored id and holds RIGHT_DELEGATE. -/
theorem accepted_chain_facts (leaf : CP) (all : Slice CP) (rk : VK) (m now : Std.U64)
    (h : tcb.dag.validate_chain leaf all rk m now = ok (.Ok ())) :
    ∃ ns, ns.length ≤ MAX_CHAIN_DEPTH + 1 ∧
      (∀ n, n ∈ ns → NodeFacts (oracle rk) m.val now.val (absP leaf) n) ∧
      (∀ n, n ∈ ns.tail → ∃ q, q ∈ all.val ∧ absP q = n ∧ tcb.dag.content_hash_matches_pure q = true ∧
        (q.rights.bv &&& DELEGATE) ≠ 0) ∧
      (∃ pre r, ns = pre ++ [r] ∧ r.issuer = Issuer.root ∧ (oracle rk).rootSigOk r = true) := by
  obtain ⟨_, ns, hp, hl⟩ := (validate_chain_ok_iff leaf all rk m now).mp h
  refine ⟨ns, hl, path_every_node hp, ?_, path_ends_at_root hp⟩
  intro n hn
  obtain ⟨hmem, hcont, hdel⟩ := path_every_parent hp n hn
  obtain ⟨q, hq, hqn⟩ := List.mem_map.mp hmem
  subst hqn
  exact ⟨q, hq, rfl, hcont, hdel⟩

theorem map_filter_absP (rk : VK) : ∀ l : List CP,
    (l.filter (fun q => tcb.dag.content_hash_matches_pure q)).map absP =
      (l.map absP).filter (oracle rk).contentOk
  | [] => rfl
  | x :: xs => by
    have ih := map_filter_absP rk xs
    cases hg : tcb.dag.content_hash_matches_pure x <;> simp [List.filter_cons, hg, ih]

/-- Relabelled and shadowing entries on the real function: removing every entry whose stored id is not its content hash
    leaves the verdict unchanged. -/
theorem forged_entries_never_change_the_verdict (leaf : CP) (all all' : Slice CP) (rk : VK) (m now : Std.U64)
    (v v' : core.result.Result Unit Str)
    (hf : all'.val = all.val.filter (fun q => tcb.dag.content_hash_matches_pure q))
    (h : tcb.dag.validate_chain leaf all rk m now = ok v)
    (h' : tcb.dag.validate_chain leaf all' rk m now = ok v') : verdict v' = verdict v := by
  rw [validate_chain_refines leaf all rk m now v h, validate_chain_refines leaf all' rk m now v' h', hf,
    map_filter_absP rk, forged_entries_irrelevant]

end authgate_kernel.refine
