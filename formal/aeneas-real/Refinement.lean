-- F3 / gap E2E-86: the Aeneas translation of the REAL authgate-kernel/src/tcb/dag.rs `validate_chain` refines the
-- Lean model `FreedomKernel.ChainBundle.chainOk` (which `chainOk_eq_walk` links to `FreedomKernel.Chain.walk`).
--
-- * No hypotheses. The crypto boundary (root_signature_ok, delegated_signature_check, content_hash_matches,
--   issuer_key_id) is `f args := ok (f_pure args)` with `f_pure` an unconstrained `opaque`
--   (formal/aeneas-real/gen_externals.py): the theorem holds for EVERY behaviour of Ed25519 / SHA-256.
-- * Loops: total correctness through Aeneas's `loop.spec_decr_nat` (termination measures, not fuel):
--   `len - i` for find_parent, `MAX_CHAIN_DEPTH + 1 - depth` for the chain walk.
import AuthgateKernel.Funs
import ChainBundle

open Aeneas Aeneas.Std Result
open FreedomKernel.Chain FreedomKernel.ChainBundle

namespace authgate_kernel.refine
open authgate_kernel

abbrev H32 := Aeneas.Std.Array Std.U8 32#usize
abbrev CP := tcb.types.CapabilityProof
/-- D3 (owner decision 2026-12-25): the bundle is a `&Vec<CapabilityProof>`, errors are `tcb.dag.ChainError`. -/
abbrev Bundle := alloc.vec.Vec CP
abbrev CErr := tcb.dag.ChainError
abbrev VK := ed25519_dalek.verifying.VerifyingKey

/-! ## Abstraction: concrete proof ↦ model proof; crypto boundary ↦ model oracle -/

def absIssuer : tcb.types.IssuerRef → Issuer H32
  | .Root => .root
  | .Delegated h => .delegated h

def absP (p : CP) : Proof H32 CP :=
  { proofHash := p.proof_hash, subject := p.subject_id, resource := p.resource_hash,
    rights := p.rights.bv, expiry := p.expiry.val, epoch := p.epoch.val, issuer := absIssuer p.issuer, raw := p }

def oracle (rk : VK) : Oracle H32 CP where
  rootSigOk p := tcb.dag.root_signature_ok_pure rk p.raw
  delegSigOk p := match tcb.dag.delegated_signature_check_pure p.raw with
    | .Ok _ => true
    | .Err _ => false
  contentOk p := tcb.dag.content_hash_matches_pure p.raw
  pkHash p := tcb.dag.issuer_key_id_pure p.raw

/-- Permit (`Ok(())`) or Deny (`Err(reason)`). -/
def verdict : core.result.Result Unit CErr → Bool
  | .Ok _ => true
  | .Err _ => false

@[simp] theorem absP_raw (p : CP) : (absP p).raw = p := rfl

@[simp] theorem oracle_rootSigOk (rk : VK) (p : Proof H32 CP) :
    (oracle rk).rootSigOk p = tcb.dag.root_signature_ok_pure rk p.raw := rfl
@[simp] theorem oracle_delegSigOk (rk : VK) (p : Proof H32 CP) :
    (oracle rk).delegSigOk p = (match tcb.dag.delegated_signature_check_pure p.raw with
      | .Ok _ => true
      | .Err _ => false) := rfl
@[simp] theorem oracle_contentOk (rk : VK) (p : Proof H32 CP) :
    (oracle rk).contentOk p = tcb.dag.content_hash_matches_pure p.raw := rfl
@[simp] theorem oracle_pkHash (rk : VK) (p : Proof H32 CP) :
    (oracle rk).pkHash p = tcb.dag.issuer_key_id_pure p.raw := rfl

/-- The model's parent predicate on concrete proofs. -/
def parentPred (rk : VK) (h : H32) (p : CP) : Bool :=
  decide (p.proof_hash = h) && tcb.dag.content_hash_matches_pure p

/-! ## Generic helpers -/

/-- Total correctness gives the equation form. -/
theorem eq_ok_of_spec {α} {m : Result α} {p : α → Prop} (h : WP.spec m p) : ∃ v, m = ok v ∧ p v := by
  cases hm : m.match with
  | ok a =>
    have h' := Result.match.isOk.mp hm
    subst h'
    exact ⟨a, rfl, (WP.spec_ok a).mp h⟩
  | vis e k =>
    have h' := Result.match.isVis.mp hm
    subst h'
    simp at h
  | div =>
    have h' := Result.match.isDiv.mp hm
    subst h'
    simp at h

theorem us_lt_iff {ty} (a b : UScalar ty) : a < b ↔ a.val < b.val := Iff.rfl

theorem allM_zip_eq {α} [DecidableEq α] (f : α × α → Result Bool)
    (hf : ∀ x y, f (x, y) = ok (decide (x = y))) :
    ∀ (l1 l2 : List α), l1.length = l2.length → List.allM f (List.zip l1 l2) = ok (decide (l1 = l2))
  | [], [], _ => by simp [List.allM] <;> rfl
  | [], _ :: _, h => by simp at h
  | _ :: _, [], h => by simp at h
  | x :: xs, y :: ys, h => by
    have ih := allM_zip_eq f hf xs ys (by simpa using h)
    by_cases hxy : x = y
    · subst hxy
      simp [List.allM, hf, ih]
    · simp [List.allM, hf, hxy] <;> rfl

/-- `[u8; 32] == [u8; 32]` is decidable equality. -/
theorem arr_eq (a b : H32) :
    core.array.equality.PartialEqArray.eq core.cmp.PartialEqU8 a b = ok (decide (a = b)) := by
  unfold core.array.equality.PartialEqArray.eq
  have hl : a.length = b.length := by simp
  rw [if_pos hl]
  refine (allM_zip_eq _ ?_ a.val b.val hl).trans ?_
  · intro x y
    first
      | simp [UScalar.eq_equiv]
      | (simp; exact (UScalar.eq_equiv x y).symm)
  · simp [Aeneas.Std.Array.eq_iff]

theorem arr_ne (a b : H32) :
    core.array.equality.PartialEqArray.ne core.cmp.PartialEqU8 a b = ok (decide (a ≠ b)) := by
  unfold core.array.equality.PartialEqArray.ne
  simp [arr_eq]

theorem drop_cons_get {α} (l : List α) (i : Nat) (h : i < l.length) : l.drop i = l[i] :: l.drop (i + 1) :=
  List.drop_eq_getElem_cons h

/-- The generated attenuation test is `(x != 0#u64) = true`. -/
theorem u64_bne (x y : Std.U64) : (x != y) = true ↔ x ≠ y := by
  first
    | exact bne_iff_ne
    | simp [bne_iff_ne]
    | (cases x; cases y; simp [bne, BEq.beq, UScalar.eq_equiv_bv_eq])

/-! ## proof_at: the one indexing site (D3) -/

/-- `proof_at all i` (dag.rs: `&all_proofs[i]` on a `&Vec`) returns element `i` whenever `i < len`. -/
theorem proof_at_spec (all : Bundle) (i : Std.Usize) (h : i.val < all.length) :
    WP.spec (tcb.dag.proof_at all i) (fun x => x = all.val[i.val]) := by
  unfold tcb.dag.proof_at
  first
    | (simp only [alloc.vec.Vec.index_slice_index]; exact alloc.vec.Vec.index_usize_spec all i h)
    | (rw [alloc.vec.Vec.index_slice_index]; exact alloc.vec.Vec.index_usize_spec all i h)
    | exact alloc.vec.Vec.index_usize_spec all i h
    | (simp [alloc.vec.Vec.index_usize, h])

/-! ## find_parent -/

theorem findParent_eq (rk : VK) (bundle : List CP) (h : H32) :
    findParent (oracle rk) (bundle.map absP) h = (bundle.find? (parentPred rk h)).map absP := by
  unfold findParent
  rw [List.find?_map]
  first
    | rfl
    | (congr 1; funext p; simp [parentPred, absP])
    | (congr 2; funext p; simp [parentPred, absP])

theorem find_parent_spec (rk : VK) (all : Bundle) (h : H32) :
    WP.spec (tcb.dag.find_parent all h) (fun r =>
      (∀ j, r = some j → j.val < all.length) ∧
      (r.bind (fun j => all.val[j.val]?)) = all.val.find? (parentPred rk h)) := by
  unfold tcb.dag.find_parent tcb.dag.find_parent_loop
  apply loop.spec_decr_nat (measure := fun (i : Std.Usize) => all.length - i.val)
    (inv := fun i => i.val ≤ all.length ∧ (all.val.drop i.val).find? (parentPred rk h) = all.val.find? (parentPred rk h))
  · intro i ⟨hle, hinv⟩
    try dsimp only
    unfold tcb.dag.find_parent_loop.body
    try dsimp only
    by_cases hlt : i.val < all.length
    · have hc : i < alloc.vec.Vec.len all := by
        show i.val < (alloc.vec.Vec.len all).val
        rw [alloc.vec.Vec.len_val]; exact hlt
      simp only [hc, ↓reduceIte]
      obtain ⟨x, hx, hxv⟩ := eq_ok_of_spec (proof_at_spec all i hlt)
      rw [hx]
      simp only [bind_ok, bind_tc_ok, arr_eq]
      have hdrop := drop_cons_get all.val i.val hlt
      by_cases hpx : parentPred rk h x = true
      · have hpe : x.proof_hash = h := by simp [parentPred] at hpx; exact hpx.1
        have hcm : tcb.dag.content_hash_matches_pure x = true := by simp [parentPred] at hpx; exact hpx.2
        have hfind : all.val.find? (parentPred rk h) = some x := by
          rw [← hinv, hdrop, List.find?_cons, ← hxv, hpx]
        have hget : all.val[i.val]? = some x := by
          rw [hxv]; exact List.getElem?_eq_getElem hlt
        simp only [tcb.dag.content_hash_matches, bind_ok, bind_tc_ok]
        simp [hpe, hcm, hfind, hget, hlt]
        exact hxv.symm
      · obtain ⟨i2, hi2, hi2v⟩ := eq_ok_of_spec (Usize.add_spec (x := i) (y := 1#usize) (by scalar_tac))
        have hnext : (all.val.drop i2.val).find? (parentPred rk h) = all.val.find? (parentPred rk h) := by
          have hpf : parentPred rk h x = false := by simpa using hpx
          have hi2e : i2.val = i.val + 1 := by scalar_tac
          rw [← hinv, hdrop, List.find?_cons, ← hxv, hpf, hi2e]
        have hle2 : i2.val ≤ all.length := by scalar_tac
        have hlt2 : all.length - i2.val < all.length - i.val := by scalar_tac
        by_cases hpe : x.proof_hash = h
        · have hcm : tcb.dag.content_hash_matches_pure x = false := by
            simp [parentPred, hpe] at hpx; simpa using hpx
          simp only [tcb.dag.content_hash_matches, bind_ok, bind_tc_ok]
          simp [hpe, hcm, hi2, hle2, hlt2, hnext]
        · simp [hpe, hi2, hle2, hlt2, hnext]
    · have hc : ¬ (i < alloc.vec.Vec.len all) := by
        show ¬ (i.val < (alloc.vec.Vec.len all).val)
        rw [alloc.vec.Vec.len_val]; exact hlt
      have hi : all.length ≤ i.val := by omega
      have hnone : all.val.find? (parentPred rk h) = none := by
        rw [← hinv, List.drop_eq_nil_of_le hi]; rfl
      simp [hc, hnone]
  · exact ⟨by simp, by simp⟩

/-! ## check_node: one step of the model's `check` -/

/-- What `check_node` returning `r` means for the model `check` at any depth `d ≤ MAX_CHAIN_DEPTH`. -/
def StepOk (rk : VK) (all : Bundle) (m now : Std.U64) (c : CP)
    (r : core.result.Result tcb.dag.Step CErr) : Prop :=
  match r with
  | .Ok .Accept => ∀ d, d ≤ MAX_CHAIN_DEPTH → check (oracle rk) (all.val.map absP) m.val now.val d (absP c) = true
  | .Ok (.Parent i) => ∃ q, all.val[i.val]? = some q ∧
      ∀ d, d ≤ MAX_CHAIN_DEPTH → check (oracle rk) (all.val.map absP) m.val now.val d (absP c) =
        check (oracle rk) (all.val.map absP) m.val now.val (d + 1) (absP q)
  | .Err _ => ∀ d, d ≤ MAX_CHAIN_DEPTH → check (oracle rk) (all.val.map absP) m.val now.val d (absP c) = false

/-- The extracted attenuation test against the model's (both: no child bit outside the parent's rights). -/
theorem atten_iff (x y : Std.U64) : (x &&& ~~~y = 0#u64) ↔ (x.bv &&& ~~~y.bv = 0) := by
  rw [U64.eq_equiv_bv_eq]
  first
    | exact Iff.rfl
    | (simp only [UScalar.bv_and, UScalar.bv_not]; exact Iff.rfl)
    | simp [UScalar.bv_and, UScalar.bv_not]

theorem right_delegate_eq : tcb.types.RIGHT_DELEGATE = 4#u64 := by
  first | rfl | (unfold tcb.types.RIGHT_DELEGATE; rfl) | simp [tcb.types.RIGHT_DELEGATE]

/-- The extracted delegate-right test against the model's. -/
theorem deleg_iff (x : Std.U64) : (x &&& tcb.types.RIGHT_DELEGATE = 0#u64) ↔ (x.bv &&& DELEGATE = 0) := by
  rw [right_delegate_eq, U64.eq_equiv_bv_eq]
  first
    | exact Iff.rfl
    | (simp only [UScalar.bv_and]; exact Iff.rfl)
    | (simp [UScalar.bv_and, DELEGATE]; rfl)

theorem check_node_spec (rk : VK) (all : Bundle) (m now : Std.U64) (c : CP) :
    WP.spec (tcb.dag.check_node c all rk m now) (StepOk rk all m now c) := by
  unfold tcb.dag.check_node
  try dsimp only
  by_cases he : c.epoch.val < m.val
  · have he' : c.epoch < m := he
    rw [if_pos he']
    simp only [WP.spec_ok]
    intro d hd
    rw [check, dif_neg (show ¬ d > MAX_CHAIN_DEPTH by omega)]
    simp [absP, he]
  have he' : ¬ c.epoch < m := he
  rw [if_neg he']
  by_cases hx : c.expiry.val ≤ now.val
  · have hx' : c.expiry ≤ now := hx
    rw [if_pos hx']
    simp only [WP.spec_ok]
    intro d hd
    rw [check, dif_neg (show ¬ d > MAX_CHAIN_DEPTH by omega)]
    simp [absP, he, hx]
  have hx' : ¬ c.expiry ≤ now := hx
  rw [if_neg hx']
  cases hiss : c.issuer with
  | Root =>
    simp only [tcb.dag.root_signature_ok, bind_ok, bind_tc_ok]
    cases hs : tcb.dag.root_signature_ok_pure rk c
    · simp only [Bool.false_eq_true, ↓reduceIte, WP.spec_ok]
      intro d hd
      rw [check, dif_neg (show ¬ d > MAX_CHAIN_DEPTH by omega)]
      simp [absP, he, hx, hiss, absIssuer, hs]
    · simp only [↓reduceIte, WP.spec_ok]
      intro d hd
      rw [check, dif_neg (show ¬ d > MAX_CHAIN_DEPTH by omega)]
      simp [absP, he, hx, hiss, absIssuer, hs]
  | Delegated ph =>
    simp only [tcb.dag.delegated_signature_check, bind_ok, bind_tc_ok]
    cases hds : tcb.dag.delegated_signature_check_pure c with
    | Err e =>
      simp only [WP.spec_ok]
      intro d hd
      rw [check, dif_neg (show ¬ d > MAX_CHAIN_DEPTH by omega)]
      simp [absP, he, hx, hiss, absIssuer, hds]
    | Ok u =>
      try simp only
      obtain ⟨o, ho, ⟨hob, hoe⟩⟩ := eq_ok_of_spec (find_parent_spec rk all ph)
      rw [ho]
      simp only [bind_ok, bind_tc_ok]
      have hfp : findParent (oracle rk) (all.val.map absP) ph = (o.bind (fun j => all.val[j.val]?)).map absP := by
        rw [findParent_eq, hoe]
      cases o with
      | none =>
        simp only [WP.spec_ok]
        intro d hd
        rw [check, dif_neg (show ¬ d > MAX_CHAIN_DEPTH by omega)]
        simp [absP, he, hx, hiss, absIssuer, hds, hfp]
      | some pi =>
        have hpi := hob pi rfl
        obtain ⟨q, hq, hqv⟩ := eq_ok_of_spec (proof_at_spec all pi hpi)
        -- the `match some pi` must be reduced before `index_usize pi` appears; simp does both
        simp only [hq, bind_ok, bind_tc_ok, arr_ne, tcb.dag.issuer_key_id, lift]
        have hget : all.val[pi.val]? = some q := by
          rw [hqv]; exact List.getElem?_eq_getElem hpi
        have hfp' : findParent (oracle rk) (all.val.map absP) ph = some (absP q) := by
          rw [hfp]; simp [hget]
        -- the model side of every branch: unfold `check` once at depth `d`
        have model : ∀ d, d ≤ MAX_CHAIN_DEPTH →
            check (oracle rk) (all.val.map absP) m.val now.val d (absP c) =
              (if c.resource_hash ≠ q.resource_hash then false
               else if tcb.dag.issuer_key_id_pure c ≠ q.subject_id then false
               else if (c.rights.bv &&& ~~~q.rights.bv) ≠ 0 then false
               else if c.expiry.val > q.expiry.val then false
               else if c.epoch.val < q.epoch.val then false
               else check (oracle rk) (all.val.map absP) m.val now.val (d + 1) (absP q)) := by
          intro d hd
          rw [check, dif_neg (show ¬ d > MAX_CHAIN_DEPTH by omega)]
          simp [absP, he, hx, hiss, absIssuer, hds, hfp']
        by_cases hr : c.resource_hash = q.resource_hash
        · by_cases hb : tcb.dag.issuer_key_id_pure c = q.subject_id
          · by_cases ha : (c.rights &&& ~~~q.rights) = 0#u64
            · have ha' := (atten_iff _ _).mp ha
              have ha0 : c.rights.bv &&& ~~~q.rights.bv = 0#64 := ha'
              by_cases hg : (q.rights &&& tcb.types.RIGHT_DELEGATE) = 0#u64
              · have hg' := (deleg_iff _).mp hg
                have hg0 : q.rights.bv &&& DELEGATE = 0#64 := hg'
                simp [hr, hb, ha, hg, u64_bne]
                intro d hd
                rw [model d hd]
                simp [hr, hb, ha', hg', ha0, hg0]
              · have hg' : ¬ (q.rights.bv &&& DELEGATE = 0) := fun h => hg ((deleg_iff _).mpr h)
                have hg0 : ¬ (q.rights.bv &&& DELEGATE = 0#64) := hg'
                -- D-28: the child narrows expiry, then epoch
                by_cases hxw : q.expiry.val < c.expiry.val
                · have hxw' : c.expiry > q.expiry := hxw
                  simp [hr, hb, ha, hg, u64_bne, hxw']
                  intro d hd
                  rw [model d hd]
                  simp [hr, hb, ha', hg', ha0, hg0, hxw]
                have hxw' : ¬ c.expiry > q.expiry := hxw
                by_cases hen : c.epoch.val < q.epoch.val
                · have hen' : c.epoch < q.epoch := hen
                  simp [hr, hb, ha, hg, u64_bne, hxw', hen']
                  intro d hd
                  rw [model d hd]
                  simp [hr, hb, ha', hg', ha0, hg0, hxw, hen]
                have hen' : ¬ c.epoch < q.epoch := hen
                have key : ∀ d, d ≤ MAX_CHAIN_DEPTH →
                    check (oracle rk) (all.val.map absP) m.val now.val d (absP c) =
                      check (oracle rk) (all.val.map absP) m.val now.val (d + 1) (absP q) := by
                  intro d hd
                  rw [model d hd]
                  simp [hr, hb, ha', hg', ha0, hg0, hxw, hen]
                simp [hr, hb, ha, hg, u64_bne, hxw', hen']
                first
                  | exact ⟨q, hget, key⟩
                  | (simp only [StepOk]; exact ⟨q, hget, key⟩)
                  | (simp [StepOk, hget]; exact key)
            · have ha' : ¬ (c.rights.bv &&& ~~~q.rights.bv = 0) := fun h => ha ((atten_iff _ _).mpr h)
              have ha0 : ¬ (c.rights.bv &&& ~~~q.rights.bv = 0#64) := ha'
              simp [hr, hb, ha, u64_bne]
              intro d hd
              rw [model d hd]
              simp [hr, hb, ha', ha0]
          · simp [hr, hb]
            intro d hd
            rw [model d hd]
            simp [hr, hb]
        · simp [hr]
          intro d hd
          rw [model d hd]
          simp [hr]

/-! ## The chain walk loop -/

theorem validate_chain_loop_spec (rk : VK) (all : Bundle) (m now : Std.U64) (next depth : Std.Usize)
    (target : Bool) (hd1 : 1 ≤ depth.val) (hdm : depth.val ≤ MAX_CHAIN_DEPTH + 1)
    (hinv : ∃ q, all.val[next.val]? = some q ∧
      check (oracle rk) (all.val.map absP) m.val now.val depth.val (absP q) = target) :
    WP.spec (tcb.dag.validate_chain_loop all rk m now next depth) (fun v => verdict v = target) := by
  unfold tcb.dag.validate_chain_loop
  apply loop.spec_decr_nat (measure := fun (x : Std.Usize × Std.Usize) => MAX_CHAIN_DEPTH + 1 - x.2.val)
    (inv := fun x => 1 ≤ x.2.val ∧ x.2.val ≤ MAX_CHAIN_DEPTH + 1 ∧ ∃ q, all.val[x.1.val]? = some q ∧
      check (oracle rk) (all.val.map absP) m.val now.val x.2.val (absP q) = target)
  · rintro ⟨nx, dp⟩ ⟨h1, h2, q, hq, hqt⟩
    try dsimp only
    unfold tcb.dag.validate_chain_loop.body
    try dsimp only
    have hmax : (tcb.dag.MAX_CHAIN_DEPTH).val = MAX_CHAIN_DEPTH := by
      simp [tcb.dag.MAX_CHAIN_DEPTH, MAX_CHAIN_DEPTH]
    by_cases hd : dp.val > MAX_CHAIN_DEPTH
    · have hd' : dp > tcb.dag.MAX_CHAIN_DEPTH := by
        show tcb.dag.MAX_CHAIN_DEPTH.val < dp.val
        rw [hmax]; exact hd
      rw [if_pos hd']
      simp only [WP.spec_ok, verdict]
      rw [← hqt, check]
      simp [hd]
    · have hd' : ¬ dp > tcb.dag.MAX_CHAIN_DEPTH := by
        show ¬ tcb.dag.MAX_CHAIN_DEPTH.val < dp.val
        rw [hmax]; exact hd
      rw [if_neg hd']
      have hdp16 : dp.val ≤ 16 := by unfold MAX_CHAIN_DEPTH at hd; omega
      obtain ⟨dp1, hdp1, hdp1v⟩ := eq_ok_of_spec (Usize.add_spec (x := dp) (y := 1#usize) (by
        first
          | scalar_tac
          | (have hb := Usize.bounds_eq; simp only [U32.max, U64.max] at hb; scalar_tac)))
      have hdp1e : dp1.val = dp.val + 1 := by
        first | scalar_tac | (rw [hdp1v]; rfl) | simp [hdp1v]
      have hlt : nx.val < all.length := by
        have := List.getElem?_eq_some_iff.mp hq
        exact this.1
      obtain ⟨c, hc, hcv⟩ := eq_ok_of_spec (proof_at_spec all nx hlt)
      have hcq : c = q := by
        rw [hcv]; have := List.getElem?_eq_some_iff.mp hq; exact this.2
      subst hcq
      obtain ⟨r, hr, hrs⟩ := eq_ok_of_spec (check_node_spec rk all m now c)
      simp only [hdp1, hc, hr, bind_ok, bind_tc_ok]
      have hdle : dp.val ≤ MAX_CHAIN_DEPTH := by omega
      cases r with
      | Ok s =>
        cases s with
        | Accept =>
          simp only [WP.spec_ok, verdict]
          rw [← hqt]; exact (hrs dp.val hdle).symm
        | Parent i =>
          obtain ⟨q', hq', hstep⟩ := hrs
          simp only [WP.spec_ok]
          refine ⟨⟨?_, ?_, q', hq', ?_⟩, ?_⟩
          · show 1 ≤ dp1.val; omega
          · show dp1.val ≤ MAX_CHAIN_DEPTH + 1; omega
          · show check (oracle rk) (all.val.map absP) m.val now.val dp1.val (absP q') = target
            rw [← hqt, hstep dp.val hdle, hdp1e]
          · show MAX_CHAIN_DEPTH + 1 - dp1.val < MAX_CHAIN_DEPTH + 1 - dp.val; omega
      | Err e =>
        simp only [WP.spec_ok, verdict]
        rw [← hqt]; exact (hrs dp.val hdle).symm
  · exact ⟨hd1, hdm, hinv⟩

/-! ## Main theorems -/

/-- Total correctness: `validate_chain` returns (no panic, no divergence) and its verdict is the model's. -/
theorem validate_chain_spec (leaf : CP) (all : Bundle) (rk : VK) (m now : Std.U64) :
    WP.spec (tcb.dag.validate_chain leaf all rk m now)
      (fun v => verdict v = chainOk (oracle rk) (all.val.map absP) m.val now.val (absP leaf)) := by
  unfold tcb.dag.validate_chain
  -- RT31-1: the leaf's own content-hash check comes first
  simp only [tcb.dag.content_hash_matches, bind_ok, bind_tc_ok]
  cases hcm : tcb.dag.content_hash_matches_pure leaf
  · -- relabelled leaf: Deny, and the model's `contentOk leaf && _` is false
    split <;> first
      | (rename_i hif; simp at hif; done)
      | simp [verdict, chainOk, hcm]
  -- the impossible (deny) branch of the leaf check is discharged; what remains is the walk
  split <;> try (rename_i hif; simp at hif; done)
  have hchain : chainOk (oracle rk) (all.val.map absP) m.val now.val (absP leaf) =
      check (oracle rk) (all.val.map absP) m.val now.val 0 (absP leaf) := by
    simp [chainOk, hcm]
  rw [hchain]
  obtain ⟨r, hr, hrs⟩ := eq_ok_of_spec (check_node_spec rk all m now leaf)
  rw [hr]
  simp only [bind_ok, bind_tc_ok]
  cases r with
  | Ok s =>
    cases s with
    | Accept =>
      simp only [WP.spec_ok, verdict]
      exact (hrs 0 (by simp [MAX_CHAIN_DEPTH])).symm
    | Parent i =>
      obtain ⟨q, hq, hstep⟩ := hrs
      try simp only
      apply validate_chain_loop_spec rk all m now i 1#usize _ (by simp) (by simp [MAX_CHAIN_DEPTH])
      exact ⟨q, hq, by rw [hstep 0 (by simp [MAX_CHAIN_DEPTH])]; simp⟩
  | Err e =>
    simp only [WP.spec_ok, verdict]
    exact (hrs 0 (by simp [MAX_CHAIN_DEPTH])).symm

/-- (1) Refinement: whatever the extracted function returns IS the model's verdict. -/
theorem validate_chain_refines (leaf : CP) (all : Bundle) (rk : VK) (m now : Std.U64)
    (v : core.result.Result Unit CErr) (h : tcb.dag.validate_chain leaf all rk m now = ok v) :
    verdict v = chainOk (oracle rk) (all.val.map absP) m.val now.val (absP leaf) := by
  have hs := validate_chain_spec leaf all rk m now
  rw [h] at hs
  exact (WP.spec_ok v).mp hs

/-- (2) Converse: for every input the extracted function returns `ok v` (never panics, never diverges), and `v`
    carries the model's verdict. In particular `chainOk .. = b → ∃ v, validate_chain .. = ok v ∧ verdict v = b`. -/
theorem validate_chain_complete (leaf : CP) (all : Bundle) (rk : VK) (m now : Std.U64) :
    ∃ v, tcb.dag.validate_chain leaf all rk m now = ok v ∧
      verdict v = chainOk (oracle rk) (all.val.map absP) m.val now.val (absP leaf) :=
  eq_ok_of_spec (validate_chain_spec leaf all rk m now)

/-! ## Non-vacuity: concrete witnesses on the EXTRACTED function -/

/-- Deny witness (no crypto involved): a leaf whose epoch predates `min_epoch` is rejected. -/
theorem witness_deny_epoch (leaf : CP) (all : Bundle) (rk : VK) (m now : Std.U64)
    (h : leaf.epoch.val < m.val) :
    ∃ v, tcb.dag.validate_chain leaf all rk m now = ok v ∧ verdict v = false := by
  obtain ⟨v, hv, hvv⟩ := validate_chain_complete leaf all rk m now
  refine ⟨v, hv, ?_⟩
  rw [hvv, chainOk, check]
  simp [absP, h, MAX_CHAIN_DEPTH]

/-- Permit witness: a root-issued, unexpired, current-epoch leaf whose signature the root key accepts is permitted.
    (Whether a given signature verifies is the crypto oracle's business; the theorem is about every outcome.) -/
theorem witness_permit_root (leaf : CP) (all : Bundle) (rk : VK) (m now : Std.U64)
    (hroot : leaf.issuer = .Root) (he : m.val ≤ leaf.epoch.val) (hx : now.val < leaf.expiry.val)
    (hs : tcb.dag.root_signature_ok_pure rk leaf = true) (hc : tcb.dag.content_hash_matches_pure leaf = true) :
    ∃ v, tcb.dag.validate_chain leaf all rk m now = ok v ∧ verdict v = true := by
  obtain ⟨v, hv, hvv⟩ := validate_chain_complete leaf all rk m now
  refine ⟨v, hv, ?_⟩
  rw [hvv, chainOk, check]
  have h1 : ¬ leaf.epoch.val < m.val := by omega
  have h2 : ¬ leaf.expiry.val ≤ now.val := by omega
  simp [absP, h1, h2, hroot, absIssuer, hs, hc, MAX_CHAIN_DEPTH]

/-- RT31-1 Deny witness: a leaf whose stored id is not its content hash is rejected, whatever else holds. -/
theorem witness_deny_leaf_relabel (leaf : CP) (all : Bundle) (rk : VK) (m now : Std.U64)
    (hc : tcb.dag.content_hash_matches_pure leaf = false) :
    ∃ v, tcb.dag.validate_chain leaf all rk m now = ok v ∧ verdict v = false := by
  obtain ⟨v, hv, hvv⟩ := validate_chain_complete leaf all rk m now
  exact ⟨v, hv, by rw [hvv]; simp [chainOk, hc]⟩

/-- Both verdicts occur for one and the same oracle behaviour (the witnesses above apply simultaneously). -/
theorem both_verdicts_reachable (leaf : CP) (all : Bundle) (rk : VK) (now : Std.U64)
    (hroot : leaf.issuer = .Root) (he : 1 ≤ leaf.epoch.val) (hx : now.val < leaf.expiry.val)
    (hs : tcb.dag.root_signature_ok_pure rk leaf = true) (hc : tcb.dag.content_hash_matches_pure leaf = true)
    (m2 : Std.U64) (hm2 : leaf.epoch.val < m2.val) :
    (∃ v, tcb.dag.validate_chain leaf all rk 1#u64 now = ok v ∧ verdict v = true) ∧
    (∃ v, tcb.dag.validate_chain leaf all rk m2 now = ok v ∧ verdict v = false) :=
  ⟨witness_permit_root leaf all rk 1#u64 now hroot (by simpa using he) hx hs hc,
   witness_deny_epoch leaf all rk m2 now hm2⟩

end authgate_kernel.refine
