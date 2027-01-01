-- formal/lean4/FreedomKernel/ChainRules.lean
-- The rules of `validate_chain`, stated for EVERY node and EVERY hop of an accepted chain.
--
-- `Chain.walk_sound` and `ChainBundle.chainOk_sound` speak about the leaf and the root grant only. Expiry of every
-- link, the delegate right of every parent and the genuineness of every parent need a statement about the nodes in
-- between. `chainOk_iff_path` gives it, in both directions: `chainOk` accepts exactly when a chain exists that obeys
-- every rule below.
--
-- Relabelled and shadowed parents: `forged_entries_irrelevant` and `shadow_entry_irrelevant` say that bundle entries
-- whose stored id is not their content hash never change a verdict, wherever they are placed.
-- `parent_has_the_committed_content` says what a content-hash match means; its cryptographic assumption is an explicit
-- hypothesis.
--
-- Boundary: `now ≤ expiry` (a node is still valid at `now = expiry`), as in dag.rs.
import ChainBundle

namespace FreedomKernel.ChainRules

open FreedomKernel.Chain FreedomKernel.ChainBundle

variable {H R : Type} [DecidableEq H]

/-! ## The rules -/

/-- Rules of a single node: not from before `min_epoch`, not expired at `now`. -/
structure NodeFresh (m now : Nat) (p : Proof H R) : Prop where
  epoch : m ≤ p.epoch
  expiry : now ≤ p.expiry

/-- Rules of one hop from child `c` to the parent `p` that the code looked up for it. -/
structure HopOk (O : Oracle H R) (bundle : List (Proof H R)) (c p : Proof H R) : Prop where
  found : ∃ h, c.issuer = Issuer.delegated h ∧ findParent O bundle h = some p
  childSig : O.delegSigOk c = true
  resource : c.resource = p.resource
  binding : O.pkHash c = p.subject
  attenuation : NoExcess c.rights p.rights
  delegate : (p.rights &&& DELEGATE) ≠ 0

/-- `ns` is an accepted chain from `c` (first) to a root grant (last). -/
inductive ChainPath (O : Oracle H R) (bundle : List (Proof H R)) (m now : Nat) :
    Proof H R → List (Proof H R) → Prop where
  | root (c : Proof H R) : NodeFresh m now c → c.issuer = Issuer.root → O.rootSigOk c = true →
      ChainPath O bundle m now c [c]
  | hop (c p : Proof H R) (tl : List (Proof H R)) : NodeFresh m now c → HopOk O bundle c p →
      ChainPath O bundle m now p tl → ChainPath O bundle m now c (c :: tl)

/-- The signature that belongs to the node's own `issuer` field verifies. -/
def SignedOk (O : Oracle H R) (n : Proof H R) : Prop :=
  (n.issuer = Issuer.root ∧ O.rootSigOk n = true) ∨
    (∃ h, n.issuer = Issuer.delegated h ∧ O.delegSigOk n = true)

/-- What holds for every node `n` of an accepted chain that starts at `leaf`. -/
structure NodeFacts (O : Oracle H R) (m now : Nat) (leaf n : Proof H R) : Prop where
  epoch : m ≤ n.epoch
  expiry : now ≤ n.expiry
  resource : leaf.resource = n.resource
  attenuation : NoExcess leaf.rights n.rights
  signed : SignedOk O n

/-! ## Facts about the parent lookup -/

theorem find_facts {α : Type} (q : α → Bool) :
    ∀ (l : List α) (a : α), l.find? q = some a → a ∈ l ∧ q a = true
  | [], a, h => by simp at h
  | x :: xs, a, h => by
    cases hq : q x with
    | true =>
      simp only [List.find?, hq] at h
      have hxa : x = a := Option.some.inj h
      rw [← hxa]
      exact ⟨List.mem_cons.mpr (Or.inl rfl), hq⟩
    | false =>
      simp only [List.find?, hq] at h
      have ih := find_facts q xs a h
      exact ⟨List.mem_cons.mpr (Or.inr ih.1), ih.2⟩

/-- The parent the code uses is in the bundle, carries the id the child committed to, and hashes to that id. -/
theorem findParent_some {O : Oracle H R} {bundle : List (Proof H R)} {h : H} {p : Proof H R}
    (hf : findParent O bundle h = some p) :
    p ∈ bundle ∧ p.proofHash = h ∧ O.contentOk p = true := by
  unfold findParent at hf
  obtain ⟨hm, hq⟩ := find_facts _ _ _ hf
  simp only [Bool.and_eq_true, decide_eq_true_eq] at hq
  exact ⟨hm, hq.1, hq.2⟩

theorem find_filter {α : Type} (q g : α → Bool) (hqg : ∀ a, q a = true → g a = true) :
    ∀ l : List α, (l.filter g).find? q = l.find? q
  | [] => rfl
  | x :: xs => by
    have ih := find_filter q g hqg xs
    cases hg : g x with
    | true => simp only [List.filter, hg, List.find?, ih]
    | false =>
      have hq : q x = false := by
        cases hq : q x with
        | false => rfl
        | true => rw [hqg x hq] at hg; exact hg
      simp only [List.filter, hg, List.find?, hq, ih]

theorem find_skip {α : Type} {q : α → Bool} {x : α} (hx : q x = false) :
    ∀ pre post : List α, (pre ++ x :: post).find? q = (pre ++ post).find? q
  | [], post => by simp only [List.nil_append, List.find?, hx]
  | y :: ys, post => by
    have ih := find_skip hx ys post
    simp only [List.cons_append, List.find?, ih]

/-! ## One step of the model -/

theorem check_step (O : Oracle H R) (bundle : List (Proof H R)) (m now d : Nat) (c : Proof H R)
    (hd : ¬ d > MAX_CHAIN_DEPTH) :
    check O bundle m now d c = true ↔
      m ≤ c.epoch ∧ now ≤ c.expiry ∧
      ((c.issuer = Issuer.root ∧ O.rootSigOk c = true) ∨
       (∃ h p, c.issuer = Issuer.delegated h ∧ O.delegSigOk c = true ∧ findParent O bundle h = some p ∧
          c.resource = p.resource ∧ O.pkHash c = p.subject ∧ NoExcess c.rights p.rights ∧
          (p.rights &&& DELEGATE) ≠ 0 ∧ check O bundle m now (d + 1) p = true)) := by
  by_cases he : c.epoch < m
  · have h1 : check O bundle m now d c = false := by unfold check; simp [hd, he]
    constructor
    · intro h; rw [h1] at h; cases h
    · intro h; exact absurd h.1 (by omega)
  by_cases hx : c.expiry < now
  · have h1 : check O bundle m now d c = false := by unfold check; simp [hd, he, hx]
    constructor
    · intro h; rw [h1] at h; cases h
    · intro h; exact absurd h.2.1 (by omega)
  have he' : m ≤ c.epoch := by omega
  have hx' : now ≤ c.expiry := by omega
  cases hi : c.issuer with
  | root =>
    have h1 : check O bundle m now d c = O.rootSigOk c := by unfold check; simp [hd, he, hx, hi]
    rw [h1]
    constructor
    · intro h; exact ⟨he', hx', Or.inl ⟨rfl, h⟩⟩
    · intro h
      rcases h.2.2 with h | ⟨_, _, h', _⟩
      · exact h.2
      · cases h'
  | delegated h =>
    cases hs : O.delegSigOk c with
    | false =>
      have h1 : check O bundle m now d c = false := by unfold check; simp [hd, he, hx, hi, hs]
      constructor
      · intro h'; rw [h1] at h'; cases h'
      · intro h'
        rcases h'.2.2 with h' | ⟨_, _, _, h', _⟩
        · cases h'.1
        · cases h'
    | true =>
      cases hp : findParent O bundle h with
      | none =>
        have h1 : check O bundle m now d c = false := by unfold check; simp [hd, he, hx, hi, hs, hp]
        constructor
        · intro h'; rw [h1] at h'; cases h'
        · intro h'
          rcases h'.2.2 with h' | ⟨h2, q, hi', _, hfp, _⟩
          · cases h'.1
          · cases hi'
            rw [hp] at hfp; cases hfp
      | some p =>
        have h1 : check O bundle m now d c =
            (if c.resource ≠ p.resource then false
             else if O.pkHash c ≠ p.subject then false
             else if (c.rights &&& ~~~p.rights) ≠ 0 then false
             else if (p.rights &&& DELEGATE) = 0 then false
             else check O bundle m now (d + 1) p) := by
          conv => lhs; unfold check
          first
            | (simp only [hd, he, hx, hi, hs, hp, dite_false, if_false, Bool.true_eq_false]; done)
            | (simp [hd, he, hx, hi, hs, hp]; done)
        rw [h1]
        constructor
        · intro h'
          split at h'
          · cases h'
          rename_i hr
          split at h'
          · cases h'
          rename_i hb
          split at h'
          · cases h'
          rename_i ha
          split at h'
          · cases h'
          rename_i hg
          exact ⟨he', hx', Or.inr ⟨h, p, rfl, rfl, hp, Classical.not_not.mp hr, Classical.not_not.mp hb,
            Classical.not_not.mp ha, hg, h'⟩⟩
        · intro h'
          rcases h'.2.2 with h' | ⟨h2, q, hi', _, hfp, hr, hb, ha, hg, hrec⟩
          · cases h'.1
          · cases hi'
            rw [hp] at hfp
            have hpq : p = q := Option.some.inj hfp
            subst hpq
            rw [if_neg (show ¬ (c.resource ≠ p.resource) from fun hn => hn hr),
              if_neg (show ¬ (O.pkHash c ≠ p.subject) from fun hn => hn hb),
              if_neg (show ¬ ((c.rights &&& ~~~p.rights) ≠ 0) from fun hn => hn ha),
              if_neg hg]
            exact hrec

/-! ## The whole chain -/

theorem path_head {O : Oracle H R} {bundle : List (Proof H R)} {m now : Nat} {c : Proof H R}
    {ns : List (Proof H R)} (hp : ChainPath O bundle m now c ns) : ∃ tl, ns = c :: tl := by
  cases hp with
  | root _ _ _ _ => exact ⟨[], rfl⟩
  | hop _ p tl _ _ _ => exact ⟨tl, rfl⟩

theorem path_length_pos {O : Oracle H R} {bundle : List (Proof H R)} {m now : Nat} {c : Proof H R}
    {ns : List (Proof H R)} (hp : ChainPath O bundle m now c ns) : 0 < ns.length := by
  obtain ⟨tl, h⟩ := path_head hp
  rw [h]
  exact Nat.succ_pos _

/-- The walk from depth `d` accepts exactly when a chain exists that obeys every rule and fits the depth limit. -/
theorem check_iff_path (O : Oracle H R) (bundle : List (Proof H R)) (m now : Nat) :
    ∀ (f d : Nat) (c : Proof H R), MAX_CHAIN_DEPTH + 1 ≤ d + f →
      (check O bundle m now d c = true ↔
        ∃ ns, ChainPath O bundle m now c ns ∧ d + ns.length ≤ MAX_CHAIN_DEPTH + 1) := by
  have too_deep : ∀ (d : Nat) (c : Proof H R), d > MAX_CHAIN_DEPTH →
      (check O bundle m now d c = true ↔
        ∃ ns, ChainPath O bundle m now c ns ∧ d + ns.length ≤ MAX_CHAIN_DEPTH + 1) := by
    intro d c hd
    have h1 : check O bundle m now d c = false := by unfold check; simp [hd]
    constructor
    · intro h; rw [h1] at h; cases h
    · rintro ⟨ns, hp, hl⟩
      have hpos := path_length_pos hp
      exact absurd hl (by omega)
  intro f
  induction f with
  | zero => intro d c hf; exact too_deep d c (by omega)
  | succ f ih =>
    intro d c hf
    by_cases hd : d > MAX_CHAIN_DEPTH
    · exact too_deep d c hd
    · rw [check_step O bundle m now d c hd]
      constructor
      · rintro ⟨he, hx, hor⟩
        rcases hor with ⟨hi, hs⟩ | ⟨h, p, hi, hs, hfp, hr, hb, ha, hg, hrec⟩
        · refine ⟨[c], ChainPath.root c ⟨he, hx⟩ hi hs, ?_⟩
          simp only [List.length_cons, List.length_nil]
          omega
        · obtain ⟨tl, hp, hl⟩ := (ih (d + 1) p (by omega)).mp hrec
          refine ⟨c :: tl, ChainPath.hop c p tl ⟨he, hx⟩ ⟨⟨h, hi, hfp⟩, hs, hr, hb, ha, hg⟩ hp, ?_⟩
          simp only [List.length_cons]
          omega
      · rintro ⟨ns, hp, hl⟩
        cases hp with
        | root _ hfr hi hs => exact ⟨hfr.epoch, hfr.expiry, Or.inl ⟨hi, hs⟩⟩
        | hop _ p tl hfr hh ht =>
          obtain ⟨h, hi, hfp⟩ := hh.found
          simp only [List.length_cons] at hl
          exact ⟨hfr.epoch, hfr.expiry, Or.inr ⟨h, p, hi, hh.childSig, hfp, hh.resource, hh.binding,
            hh.attenuation, hh.delegate, (ih (d + 1) p (by omega)).mpr ⟨tl, ht, by omega⟩⟩⟩

/-- `chainOk` accepts exactly when the leaf's stored id is its content hash and a chain of at most 17 nodes
    (16 delegations) from the leaf to a root grant obeys every rule. -/
theorem chainOk_iff_path (O : Oracle H R) (bundle : List (Proof H R)) (m now : Nat) (leaf : Proof H R) :
    chainOk O bundle m now leaf = true ↔
      O.contentOk leaf = true ∧
        ∃ ns, ChainPath O bundle m now leaf ns ∧ ns.length ≤ MAX_CHAIN_DEPTH + 1 := by
  have h := check_iff_path O bundle m now (MAX_CHAIN_DEPTH + 1) 0 leaf (by omega)
  simp only [Nat.zero_add] at h
  unfold chainOk
  rw [Bool.and_eq_true, h]

/-! ## Rule by rule, for every node of an accepted chain -/

/-- Epoch, expiry, resource, attenuation against the leaf, and signature: for EVERY node. -/
theorem path_every_node {O : Oracle H R} {bundle : List (Proof H R)} {m now : Nat} {c : Proof H R}
    {ns : List (Proof H R)} (hp : ChainPath O bundle m now c ns) :
    ∀ n, n ∈ ns → NodeFacts O m now c n := by
  induction hp with
  | root c hf hi hs =>
    intro n hn
    have hnc : n = c := by simpa using hn
    rw [hnc]
    exact ⟨hf.epoch, hf.expiry, rfl, noExcess_refl _, Or.inl ⟨hi, hs⟩⟩
  | hop c p tl hf hh _ ih =>
    intro n hn
    rcases List.mem_cons.mp hn with hnc | hn'
    · obtain ⟨h, hi, _⟩ := hh.found
      rw [hnc]
      exact ⟨hf.epoch, hf.expiry, rfl, noExcess_refl _, Or.inr ⟨h, hi, hh.childSig⟩⟩
    · have hr := ih n hn'
      exact ⟨hr.epoch, hr.expiry, hh.resource.trans hr.resource, noExcess_trans hh.attenuation hr.attenuation,
        hr.signed⟩

/-- Every parent (every node after the leaf) comes from the bundle, hashes to its stored id and holds the
    delegate right. -/
theorem path_every_parent {O : Oracle H R} {bundle : List (Proof H R)} {m now : Nat} {c : Proof H R}
    {ns : List (Proof H R)} (hp : ChainPath O bundle m now c ns) :
    ∀ n, n ∈ ns.tail → n ∈ bundle ∧ O.contentOk n = true ∧ (n.rights &&& DELEGATE) ≠ 0 := by
  induction hp with
  | root c _ _ _ => intro n hn; simp at hn
  | hop c p tl _ hh ht ih =>
    intro n hn
    obtain ⟨tl', htl⟩ := path_head ht
    have hn' : n = p ∨ n ∈ tl' := by rw [htl] at hn; simpa using hn
    rcases hn' with hnp | hn'
    · obtain ⟨h, _, hfp⟩ := hh.found
      obtain ⟨h1, _, h3⟩ := findParent_some hfp
      rw [hnp]
      exact ⟨h1, h3, hh.delegate⟩
    · exact ih n (by rw [htl]; simpa using hn')

/-- The chain ends in a grant issued by the root and signed by the root key. -/
theorem path_ends_at_root {O : Oracle H R} {bundle : List (Proof H R)} {m now : Nat} {c : Proof H R}
    {ns : List (Proof H R)} (hp : ChainPath O bundle m now c ns) :
    ∃ pre r, ns = pre ++ [r] ∧ r.issuer = Issuer.root ∧ O.rootSigOk r = true := by
  induction hp with
  | root c _ hi hs => exact ⟨[], c, rfl, hi, hs⟩
  | hop c p tl _ _ _ ih =>
    obtain ⟨pre, r, h, hi, hs⟩ := ih
    exact ⟨c :: pre, r, congrArg (List.cons c) h, hi, hs⟩

/-! ## Relabelled and shadowed parents -/

theorem path_congr {O : Oracle H R} {b1 b2 : List (Proof H R)}
    (hb : ∀ h, findParent O b1 h = findParent O b2 h) {m now : Nat} {c : Proof H R} {ns : List (Proof H R)}
    (hp : ChainPath O b1 m now c ns) : ChainPath O b2 m now c ns := by
  induction hp with
  | root c hf hi hs => exact ChainPath.root c hf hi hs
  | hop c p tl hf hh _ ih =>
    obtain ⟨h, hi, hfp⟩ := hh.found
    exact ChainPath.hop c p tl hf
      ⟨⟨h, hi, (hb h).symm.trans hfp⟩, hh.childSig, hh.resource, hh.binding, hh.attenuation, hh.delegate⟩ ih

/-- The bundle matters only through the parent lookup. -/
theorem chainOk_congr {O : Oracle H R} {b1 b2 : List (Proof H R)}
    (hb : ∀ h, findParent O b1 h = findParent O b2 h) (m now : Nat) (leaf : Proof H R) :
    chainOk O b1 m now leaf = chainOk O b2 m now leaf := by
  have h12 : chainOk O b1 m now leaf = true ↔ chainOk O b2 m now leaf = true := by
    rw [chainOk_iff_path, chainOk_iff_path]
    constructor
    · rintro ⟨hc, ns, hp, hl⟩
      exact ⟨hc, ns, path_congr hb hp, hl⟩
    · rintro ⟨hc, ns, hp, hl⟩
      exact ⟨hc, ns, path_congr (fun h => (hb h).symm) hp, hl⟩
  cases h1 : chainOk O b1 m now leaf <;> cases h2 : chainOk O b2 m now leaf <;> simp_all

/-- Relabelling: deleting every entry whose stored id is not its content hash changes no verdict, so such an entry can
    neither grant anything nor block anything. -/
theorem forged_entries_irrelevant (O : Oracle H R) (bundle : List (Proof H R)) (m now : Nat) (leaf : Proof H R) :
    chainOk O (bundle.filter O.contentOk) m now leaf = chainOk O bundle m now leaf := by
  apply chainOk_congr
  intro h
  unfold findParent
  apply find_filter
  intro a ha
  simp only [Bool.and_eq_true] at ha
  exact ha.2

/-- Shadowing: one such entry, put anywhere in the bundle (also in front of the genuine parent), changes no verdict. -/
theorem shadow_entry_irrelevant (O : Oracle H R) (pre post : List (Proof H R)) (q : Proof H R)
    (hq : O.contentOk q = false) (m now : Nat) (leaf : Proof H R) :
    chainOk O (pre ++ q :: post) m now leaf = chainOk O (pre ++ post) m now leaf := by
  apply chainOk_congr
  intro h
  unfold findParent
  apply find_skip
  simp [hq]

/-- Substituted content. ASSUMPTION `hcr`, collision resistance of the content hash: two entries that both hash to the
    same id agree on the hashed fields `f`. Then the parent the code uses agrees on `f` with the genuine parent `g`
    whose id the child's signature committed to. Nothing is claimed about a field outside `f`. -/
theorem parent_has_the_committed_content {O : Oracle H R} {bundle : List (Proof H R)} {X : Type}
    (f : Proof H R → X)
    (hcr : ∀ a b : Proof H R, O.contentOk a = true → O.contentOk b = true → a.proofHash = b.proofHash → f a = f b)
    {h : H} {g p : Proof H R} (hg : g.proofHash = h) (hgc : O.contentOk g = true)
    (hf : findParent O bundle h = some p) : f p = f g := by
  obtain ⟨_, hph, hpc⟩ := findParent_some hf
  exact hcr p g hpc hgc (hph.trans hg.symm)

/-! ## Non-vacuity: a shadowing entry that WOULD grant more, if its content were not checked -/

/-- Entries with expiry 100 hash to their stored id, others do not. -/
def markOracle : Oracle Nat Unit := { okOracle with contentOk := fun p => decide (p.expiry = 100) }
/-- Claims the genuine parent's id (1) but carries WRITE as well. -/
def forgedP : Proof Nat Unit := { rootP with rights := 7#64, expiry := 99 }
/-- A child that asks for READ|WRITE. -/
def greedyP : Proof Nat Unit := { childP with rights := 3#64 }

/-- With the content check, the forged entry in front does not grant WRITE ... -/
theorem witness_shadow_grants_nothing : chainOk markOracle [forgedP, rootP, greedyP] 1 50 greedyP = false := by simp (config := {decide := true}) [chainOk, check, findParent, markOracle, okOracle, forgedP, greedyP, rootP, childP, MAX_CHAIN_DEPTH, DELEGATE]
/-- ... and does not block the honest READ child. -/
theorem witness_shadow_blocks_nothing : chainOk markOracle [forgedP, rootP, childP] 1 50 childP = true := by simp (config := {decide := true}) [chainOk, check, findParent, markOracle, okOracle, forgedP, rootP, childP, MAX_CHAIN_DEPTH, DELEGATE]
/-- Without it (every entry passes `contentOk`), the same bundle grants WRITE: the check is what stops the attack. -/
theorem witness_unchecked_shadow_would_grant : chainOk okOracle [forgedP, rootP, greedyP] 1 50 greedyP = true := by simp (config := {decide := true}) [chainOk, check, findParent, okOracle, forgedP, greedyP, rootP, childP, MAX_CHAIN_DEPTH, DELEGATE]

end FreedomKernel.ChainRules
