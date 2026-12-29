-- formal/lean4/FreedomKernel/Chain.lean
-- Delegation-chain validation: model of authgate-kernel/src/tcb/dag.rs
-- `validate_chain`, without cryptography.
--
-- Gap: Ed25519 verification and the SHA-256 issuer binding (AT-5.1) are
-- abstracted as the Bools `sigOk` and `bindsParent`; the Rust walk finds each
-- parent by hash in the bundle, here the list IS that walk (leaf first).

namespace FreedomKernel.Chain

/-- `(c &&& ~~~p) = 0`: no bit of `c` outside `p` (dag.rs attenuation check). -/
def NoExcess (c p : BitVec 64) : Prop := (c &&& ~~~p) = 0

theorem noExcess_bits {c p : BitVec 64} (h : NoExcess c p) (i : Nat) (hi : i < 64)
    (hc : c.getLsbD i = true) : p.getLsbD i = true := by
  have := congrArg (fun x => x.getLsbD i) h
  -- version-robust (Lean 4.14 and 4.36): full simp instead of naming decide_True / decide_true
  cases hp : p.getLsbD i <;> simp_all [BitVec.getLsbD_and, BitVec.getLsbD_not]

theorem noExcess_of_bits {c p : BitVec 64}
    (h : ∀ i, i < 64 → c.getLsbD i = true → p.getLsbD i = true) : NoExcess c p := by
  unfold NoExcess
  apply BitVec.eq_of_getLsbD_eq
  -- 4.14 binds `(i : Fin 64)`, 4.36 binds `(i : Nat) (hi : i < 64)`
  first
    | (intro ⟨i, hi⟩
       cases hc : c.getLsbD i <;> simp_all [BitVec.getLsbD_and, BitVec.getLsbD_not, h i hi])
    | (intro i hi
       cases hc : c.getLsbD i <;> simp_all [BitVec.getLsbD_and, BitVec.getLsbD_not, h i hi])

theorem noExcess_refl (c : BitVec 64) : NoExcess c c :=
  noExcess_of_bits fun _ _ h => h

/-- Attenuation composes along a chain. -/
theorem noExcess_trans {c b a : BitVec 64} (h1 : NoExcess c b) (h2 : NoExcess b a) :
    NoExcess c a :=
  noExcess_of_bits fun i hi hc => noExcess_bits h2 i hi (noExcess_bits h1 i hi hc)

structure Node where
  epoch : Nat
  expiry : Nat
  resource : Nat
  rights : BitVec 64
  isRoot : Bool
  sigOk : Bool
  bindsParent : Bool

def MAX_CHAIN_DEPTH : Nat := 16

/-- `RIGHT_DELEGATE` (types.rs: `1 << 2`). -/
def DELEGATE : BitVec 64 := 4#64

/-- dag.rs `validate_chain`; returns the root reached and the number of hops. -/
def walk (m now : Nat) : Nat → List Node → Option (Node × Nat)
  | _, [] => none
  | d, n :: rest =>
    if d > MAX_CHAIN_DEPTH then none
    else if n.epoch < m then none
    else if n.expiry ≤ now then none
    else if n.sigOk = false then none
    else if n.isRoot = true then some (n, 0)
    else match rest with
      | [] => none
      | p :: _ =>
        if n.resource ≠ p.resource then none
        else if n.bindsParent = false then none
        else if (n.rights &&& ~~~p.rights) ≠ 0 then none
        else if (p.rights &&& DELEGATE) = 0 then none
        else if n.expiry > p.expiry then none   -- D-28: the child narrows expiry
        else if n.epoch < p.epoch then none     -- D-28: ... and epoch
        else (walk m now (d + 1) rest).map (fun rh => (rh.1, rh.2 + 1))

/-- Everything an accepted walk guarantees about its leaf and root. `now < expiry` (every node is unexpired; D-03:
    exclusive, the same boundary as engine.rs), and a root reached after at least one hop holds the delegate right. -/
theorem walk_sound (m now : Nat) : ∀ (chain : List Node) (d : Nat) (leaf : Node)
    (r : Node) (h : Nat), chain.head? = some leaf → walk m now d chain = some (r, h) →
    r.isRoot = true ∧ NoExcess leaf.rights r.rights ∧ leaf.resource = r.resource ∧
    m ≤ leaf.epoch ∧ m ≤ r.epoch ∧ d + h ≤ MAX_CHAIN_DEPTH ∧
    now < leaf.expiry ∧ now < r.expiry ∧ (h = 0 → r = leaf) ∧ (0 < h → (r.rights &&& DELEGATE) ≠ 0) := by
  intro chain
  induction chain with
  | nil => intro d leaf r h hh; simp at hh
  | cons n rest ih =>
    intro d leaf r h hh hw
    simp only [List.head?, Option.some.injEq] at hh
    subst hh
    unfold walk at hw
    split at hw; · simp at hw
    split at hw; · simp at hw
    split at hw; · simp at hw
    split at hw; · simp at hw
    rename_i hd he hx hs
    split at hw
    · rename_i hroot
      simp only [Option.some.injEq, Prod.mk.injEq] at hw
      obtain ⟨rfl, rfl⟩ := hw
      refine ⟨hroot, noExcess_refl _, rfl, by omega, by omega, by omega, by omega, by omega,
        fun _ => rfl, fun h0 => absurd h0 (Nat.lt_irrefl 0)⟩
    · split at hw
      · simp at hw
      · rename_i p ps
        split at hw; · simp at hw
        split at hw; · simp at hw
        split at hw; · simp at hw
        split at hw; · simp at hw
        split at hw; · simp at hw
        split at hw; · simp at hw
        rename_i hres hbind hrights hdel _ _
        cases hrec : walk m now (d + 1) (p :: ps) with
        | none => rw [hrec] at hw; simp at hw
        | some rh =>
          rw [hrec] at hw
          simp only [Option.map, Option.some.injEq, Prod.mk.injEq] at hw
          obtain ⟨rfl, rfl⟩ := hw
          obtain ⟨hr, hex, hresr, hep, hepr, hdep, hexp, hexpr, hz, hpos⟩ :=
            ih (d + 1) p rh.1 rh.2 rfl hrec
          have hstep : NoExcess n.rights p.rights := by
            unfold NoExcess; exact Classical.not_not.mp hrights
          refine ⟨hr, noExcess_trans hstep hex, ?_, by omega, hepr, by omega, by omega, hexpr,
            fun h0 => absurd h0 (Nat.succ_ne_zero _), fun _ => ?_⟩
          · exact (Classical.not_not.mp hres).trans hresr
          · by_cases h2 : rh.2 = 0
            · have := hz h2
              rw [this]
              exact hdel
            · exact hpos (Nat.pos_of_ne_zero h2)

/-- D-28: along an accepted walk the leaf never outlives the root grant and is never from an older epoch. -/
theorem walk_narrows (m now : Nat) : ∀ (chain : List Node) (d : Nat) (leaf : Node)
    (r : Node) (h : Nat), chain.head? = some leaf → walk m now d chain = some (r, h) →
    leaf.expiry ≤ r.expiry ∧ r.epoch ≤ leaf.epoch := by
  intro chain
  induction chain with
  | nil => intro d leaf r h hh; simp at hh
  | cons n rest ih =>
    intro d leaf r h hh hw
    simp only [List.head?, Option.some.injEq] at hh
    subst hh
    unfold walk at hw
    split at hw; · simp at hw
    split at hw; · simp at hw
    split at hw; · simp at hw
    split at hw; · simp at hw
    split at hw
    · simp only [Option.some.injEq, Prod.mk.injEq] at hw
      obtain ⟨rfl, rfl⟩ := hw
      exact ⟨Nat.le_refl _, Nat.le_refl _⟩
    · split at hw
      · simp at hw
      · rename_i p ps
        split at hw; · simp at hw
        split at hw; · simp at hw
        split at hw; · simp at hw
        split at hw; · simp at hw
        split at hw; · simp at hw
        split at hw; · simp at hw
        rename_i hxn hen
        cases hrec : walk m now (d + 1) (p :: ps) with
        | none => rw [hrec] at hw; simp at hw
        | some rh =>
          rw [hrec] at hw
          simp only [Option.map, Option.some.injEq, Prod.mk.injEq] at hw
          obtain ⟨rfl, rfl⟩ := hw
          obtain ⟨h1, h2⟩ := ih (d + 1) p rh.1 rh.2 rfl hrec
          exact ⟨by omega, by omega⟩

/-- From the leaf (d = 0): at most 16 hops, i.e. 17 nodes. -/
theorem walk_hops (m now : Nat) (n : Node) (rest : List Node) (r : Node) (h : Nat)
    (hw : walk m now 0 (n :: rest) = some (r, h)) : h ≤ MAX_CHAIN_DEPTH := by
  have := (walk_sound m now (n :: rest) 0 n r h rfl hw).2.2.2.2.2.1
  omega

/-- The leaf's rights never exceed the root grant's rights. -/
theorem walk_rights (m now : Nat) (n : Node) (rest : List Node) (r : Node) (h : Nat)
    (hw : walk m now 0 (n :: rest) = some (r, h)) : NoExcess n.rights r.rights :=
  (walk_sound m now (n :: rest) 0 n r h rfl hw).2.1

end FreedomKernel.Chain
