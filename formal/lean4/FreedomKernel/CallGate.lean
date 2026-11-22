-- formal/lean4/FreedomKernel/CallGate.lean
-- Model of authgate-kernel/src/tcb/call_gate.rs `CallGate::execute` wrapping engine.rs `verify`,
-- plus a Decision-valued model of `verify` (with the real check order and deny reasons) that is
-- proved equivalent to Engine.lean's Bool `verify`.
--
-- WHAT THIS IS: a hand-written model, NOT the Rust source; conformance is not proved here.
-- ABSTRACTED (inherited from Engine.lean): chain validation is the Bool predicate `chainOk`
-- (its reason string is a single fixed string here; dag.rs returns several); the gate's root key
-- is baked into `chainOk` and into the `sigOk` fields of revocations (they are "valid w.r.t. the
-- gate's root key"); binding-hash validity is `bindingOk`; Strings stand for `&'static str`.
-- NOT MODELLED / NOT PROVABLE here: the Rust visibility fact that `engine::verify` is `pub(crate)`
-- and `CallGate::root_key` is private. "Permit only arises via verify" is therefore proved only
-- at the level of the model's definitions (execute := verifyD, and `Decision.permit` is built
-- only in the last branch of verifyD); that no other module calls verify is a compiler-enforced
-- property of the crate, not a Lean theorem.
import Engine

namespace FreedomKernel.CallGate
open FreedomKernel.Engine

inductive Decision where
  | permit
  | deny (reason : String)
  deriving DecidableEq

/-- Layer 2 per-capability checks in the Rust order (resource, expiry, epoch, chain, rights). -/
def capCheck (chainOk : Cap → Bool) (now : Nat) (a : Action) (c : Cap) : Option String :=
  if c.resource ≠ a.resource then some "capability resource mismatch"
  else if c.expiry < now then some "capability has expired"
  else if c.epoch < a.minEpoch then some "capability epoch predates minimum required epoch"
  else if chainOk c = false then some "chain invalid"
  else if (c.rights &&& a.required) ≠ a.required then
    some "capability does not grant required rights"
  else none

/-- The `for cap in ... filter(subject == actor)` loop: first failure returns. -/
def layer2 (chainOk : Cap → Bool) (now : Nat) (a : Action) : List Cap → Option String
  | [] => none
  | c :: cs => match capCheck chainOk now a c with
      | some r => some r
      | none => layer2 chainOk now a cs

/-- engine.rs `verify`, with Decision results and the Rust layer order. -/
def verifyD (chainOk : Cap → Bool) (now : Nat) (a : Action) : Decision :=
  if a.bindingOk = false then .deny "canonical binding hash mismatch"
  else if a.caps.isEmpty then .deny "no capability proofs provided"
  else match layer2 chainOk now a (a.caps.filter (·.subject == a.actor)) with
    | some r => .deny r
    | none =>
      if (a.caps.any (·.subject == a.actor)) = false then .deny "capability not issued to this actor"
      else if (a.revs.any fun r => r.sigOk && a.caps.any (·.proofHash == r.target)) then
        .deny "capability has been explicitly revoked"
      else if consentOk chainOk a = false then
        .deny "consent required but absent, invalid, or revoked"
      else .permit

theorem capCheck_none_iff (chainOk : Cap → Bool) (now : Nat) (a : Action) (c : Cap) :
    capCheck chainOk now a c = none ↔ capOk a now chainOk c = true := by
  unfold capCheck capOk
  by_cases h1 : c.resource = a.resource <;> by_cases h2 : c.expiry < now <;>
    by_cases h3 : c.epoch < a.minEpoch <;> by_cases h4 : chainOk c = true <;>
    by_cases h5 : (c.rights &&& a.required) = a.required <;>
    simp [h1, h2, h3, h4, h5, ← Nat.not_lt]

theorem layer2_none_iff (chainOk : Cap → Bool) (now : Nat) (a : Action) (l : List Cap) :
    layer2 chainOk now a l = none ↔ ∀ c ∈ l, capOk a now chainOk c = true := by
  induction l with
  | nil => simp [layer2]
  | cons c cs ih =>
    have hc := capCheck_none_iff chainOk now a c
    simp only [layer2]
    cases hcc : capCheck chainOk now a c with
    | some r =>
      rw [hcc] at hc
      simp only [reduceCtorEq, false_iff]
      intro hall
      have := hc.mpr (hall c (List.mem_cons_self _ _))
      simp at this
    | none =>
      rw [hcc] at hc
      have hcok := hc.mp rfl
      rw [ih]
      constructor
      · intro hh x hx
        rcases List.mem_cons.mp hx with rfl | hx
        · exact hcok
        · exact hh x hx
      · intro hh x hx; exact hh x (List.mem_cons_of_mem _ hx)

theorem layer3_eq (a : Action) :
    (a.revs.any fun r => r.sigOk && a.caps.any (·.proofHash == r.target)) =
      a.caps.any fun c => revoked a c.proofHash := by
  unfold revoked
  apply Bool.eq_iff_iff.mpr
  simp only [List.any_eq_true, Bool.and_eq_true, beq_iff_eq]
  constructor
  · rintro ⟨r, hr, hs, c, hc, he⟩; exact ⟨c, hc, r, hr, hs, he.symm⟩
  · rintro ⟨c, hc, r, hr, hs, he⟩; exact ⟨r, hr, hs, c, hc, he.symm⟩

/-- The Decision-valued model agrees with Engine.lean's Bool `verify`: Permit iff verify = true.
    (So Engine.permit_sound transfers to verifyD.) -/
theorem verifyD_permit_iff (chainOk : Cap → Bool) (now : Nat) (a : Action) :
    verifyD chainOk now a = .permit ↔ verify chainOk now a = true := by
  unfold verifyD verify
  rw [layer3_eq]
  have key := layer2_none_iff chainOk now a (a.caps.filter (·.subject == a.actor))
  cases hl : layer2 chainOk now a (a.caps.filter (·.subject == a.actor)) with
  | some r =>
    rw [hl] at key
    have hn : ¬ ∀ c ∈ a.caps.filter (·.subject == a.actor), capOk a now chainOk c = true :=
      fun h => by simpa using key.mpr h
    have hal : (a.caps.filter (·.subject == a.actor)).all (capOk a now chainOk) = false := by
      cases h : (a.caps.filter (·.subject == a.actor)).all (capOk a now chainOk)
      · rfl
      · exact absurd (List.all_eq_true.mp h) hn
    rw [hal]
    generalize a.bindingOk = b1
    generalize a.caps.isEmpty = e
    cases b1 <;> cases e <;> simp
  | none =>
    rw [hl] at key
    have hal : (a.caps.filter (·.subject == a.actor)).all (capOk a now chainOk) = true :=
      List.all_eq_true.mpr (key.mp rfl)
    rw [hal]
    generalize a.bindingOk = b1
    generalize a.caps.isEmpty = e
    generalize (a.caps.any (·.subject == a.actor)) = anyA
    generalize (a.caps.any fun c => revoked a c.proofHash) = rv
    generalize consentOk chainOk a = co
    cases b1 <;> cases e <;> cases anyA <;> cases rv <;> cases co <;> simp

/-! ### The gate -/

/-- `CallGate`: holds the trust anchor (abstracted as the chain predicate for that root key). -/
structure Gate where
  chainOk : Cap → Bool

/-- `CallGate::execute`: `verify(action, &self.root_key, now)`. -/
def Gate.execute (g : Gate) (a : Action) (now : Nat) : Decision := verifyD g.chainOk now a

/-- Gate decision = engine decision: execute permits iff `Engine.verify` is true. -/
theorem execute_permit_iff (g : Gate) (a : Action) (now : Nat) :
    g.execute a now = .permit ↔ verify g.chainOk now a = true :=
  verifyD_permit_iff g.chainOk now a

/-- Every Permit from the gate carries all of Engine.permit_sound's guarantees. -/
theorem execute_permit_sound (g : Gate) (a : Action) (now : Nat)
    (h : g.execute a now = .permit) :
    a.bindingOk = true ∧
    (∃ c ∈ a.caps, c.subject = a.actor) ∧
    (∀ c ∈ a.caps, c.subject = a.actor →
        c.resource = a.resource ∧ now ≤ c.expiry ∧ a.minEpoch ≤ c.epoch ∧
        g.chainOk c = true ∧ FreedomKernel.Chain.NoExcess a.required c.rights) ∧
    (∀ c ∈ a.caps, revoked a c.proofHash = false) ∧
    (a.requiresConsent = true →
        ∃ k ∈ a.consents, k.valid = true ∧ ¬ (k.revocable = true ∧ revoked a k.id = true) ∧
          k.grantor ≠ a.actor ∧
          ∃ g' ∈ a.caps, g'.subject = k.grantor ∧ g'.resource = k.resource ∧
            (g'.rights &&& CONSENT_GRANT) ≠ 0#64 ∧ FreedomKernel.Chain.NoExcess k.rights g'.rights ∧
            g.chainOk g' = true) :=
  permit_sound g.chainOk now a ((execute_permit_iff g a now).mp h)

/-- Deny is the complement: the gate denies exactly when Engine.verify is false. -/
theorem execute_deny_iff (g : Gate) (a : Action) (now : Nat) :
    g.execute a now ≠ .permit ↔ verify g.chainOk now a = false := by
  rw [Ne, execute_permit_iff]; simp

/-- Fail-closed: a bad binding, an empty cap list, or no actor cap is never Permit,
    regardless of anything else. -/
theorem fail_closed (g : Gate) (a : Action) (now : Nat)
    (h : a.bindingOk = false ∨ a.caps.isEmpty = true ∨ a.caps.any (·.subject == a.actor) = false) :
    g.execute a now ≠ .permit := by
  rw [execute_deny_iff]
  unfold verify
  rcases h with h | h | h <;> simp [h]

end FreedomKernel.CallGate
