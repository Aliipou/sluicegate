-- formal/aeneas-engine/Refinement.lean
-- Second, independent refinement of sluicegate `tcb::engine::verify` (engine.rs 924aed00, consent.rs 9b35aa71,
-- types.rs 30be7640 at 1f28afd): the Charon/Aeneas extraction of the REAL Rust function, against a Lean spec.
--
-- Spec (`permits`), in code order: Layer 1 binding; non-empty bundle; Layer 2 every cap issued to the actor passes
-- resource, expiry, epoch, validate_chain, rights; some cap is issued to the actor; Layer 3 no root-signed revocation
-- targets the content hash of a bundled cap; Layer 4 if consent is required, some consent passes verify_consent and
-- is not revoked (a revocable consent is revoked by a root-signed revocation naming its consent_id).
--
-- Crypto is uninterpreted: every boundary function below is `f args := ok (f_pure args)` with `f_pure` an
-- unconstrained `opaque` (gen_externals.py). validate_chain is one of them: it is refined separately
-- (refine/aeneas-validate-chain-main, formal/aeneas-real), so here its verdict is an arbitrary function of its
-- arguments.
--
-- Loops: each Rust `while` is Aeneas's `loop`; proved with `loop.spec_decr_nat`, measure `len - index`.
-- Nothing is admitted and no axiom is added; `#print axioms` must show only propext, Classical.choice, Quot.sound.
import AuthgateKernel.Funs
import Aeneas

open Aeneas Aeneas.Std Result ControlFlow
open authgate_kernel

namespace authgate_kernel.engine_refine

abbrev CA := tcb.types.CanonicalAction
abbrev CP := tcb.types.CapabilityProof
abbrev RP := tcb.types.RevocationProof
abbrev CR := tcb.consent.ConsentRecord
abbrev VK := ed25519_dalek.verifying.VerifyingKey

/-! ## The spec -/

def isPermit : tcb.types.Decision → Bool
  | .Permit => true
  | .Deny _ => false

def isOkR {α β} : core.result.Result α β → Bool
  | .Ok _ => true
  | .Err _ => false

def capsL (a : CA) : List CP := a.capability_proofs.val
def revsL (a : CA) : List RP := a.revocation_proofs.val
def consL (a : CA) : List CR := a.consent_proofs.val

/-- The bundle as the slice `validate_chain` receives. -/
def capsSlice (a : CA) : Slice CP :=
  Slice.from (capsL a) (by
    first
      | exact a.capability_proofs.property
      | (unfold capsL; scalar_tac)
      | simp [capsL])

/-- `validate_chain(cap, &action.capability_proofs, root_key, action.min_epoch, now)` is `Ok`. -/
def chainOk (a : CA) (rk : VK) (now : Std.U64) (c : CP) : Bool :=
  isOkR (tcb.dag.validate_chain_pure c (capsSlice a) rk a.min_epoch now)

def isActor (a : CA) (c : CP) : Bool := decide (c.subject_id = a.actor_id)

/-- Layer 2 for one cap issued to the actor, in code order: resource, expiry, epoch, chain, rights. -/
def capPasses (a : CA) (rk : VK) (now : Std.U64) (c : CP) : Bool :=
  decide (c.resource_hash = a.resource_hash) && decide (now.val ≤ c.expiry.val) &&
  decide (a.min_epoch.val ≤ c.epoch.val) && chainOk a rk now c &&
  decide ((c.rights &&& a.required_rights) = a.required_rights)

def capOk (a : CA) (rk : VK) (now : Std.U64) (c : CP) : Bool := !isActor a c || capPasses a rk now c

/-- Layer 3: some cap's content hash is the revocation's target. -/
def targets (caps : List CP) (r : RP) : Bool :=
  caps.any (fun c => decide (tcb.dag.content_hash_pure c = r.target_proof_hash))

def revoked (rk : VK) (caps : List CP) (revs : List RP) : Bool :=
  revs.any (fun r => tcb.engine.verify_revocation_sig_pure r rk && targets caps r)

/-- consent::verify_consent is `Ok`, in code order. -/
def consentRecordOk (c : CR) (actor res : Std.Array Std.U8 32#usize) (req now : Std.U64) : Bool :=
  decide (c.grantor = tcb.consent.grantor_key_id_pure c) && decide (c.grantee = actor) &&
  decide (c.resource_hash = res) && decide ((c.rights &&& req) = req) &&
  (decide (c.expires_at = 0#u64) || decide (now.val ≤ c.expires_at.val)) &&
  decide (c.consent_id = tcb.consent.ConsentRecord.compute_consent_id_pure c) &&
  tcb.consent.consent_signature_ok_pure c

def consentRevoked (rk : VK) (revs : List RP) (c : CR) : Bool :=
  c.revocable && revs.any (fun r => decide (r.target_proof_hash = c.consent_id) && tcb.engine.verify_revocation_sig_pure r rk)

def hasConsent (a : CA) (rk : VK) (now : Std.U64) : Bool :=
  (consL a).any (fun c => consentRecordOk c a.actor_id a.resource_hash a.required_rights now &&
    !consentRevoked rk (revsL a) c)

/-- What happens after the Layer-2 loop: actor cap present, Layer 3, Layer 4. -/
def tailOk (a : CA) (rk : VK) (now : Std.U64) : Bool :=
  !revoked rk (capsL a) (revsL a) && (!a.requires_consent || hasConsent a rk now)

/-- **The spec.** `engine::verify` permits exactly when this holds. -/
def permits (a : CA) (rk : VK) (now : Std.U64) : Bool :=
  tcb.types.CanonicalAction.verify_binding_pure a && !(capsL a).isEmpty &&
  (capsL a).all (capOk a rk now) && (capsL a).any (isActor a) && tailOk a rk now

/-! ## Helpers -/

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

theorem drop_cons_get {α} (l : List α) (i : Nat) (h : i < l.length) : l.drop i = l[i] :: l.drop (i + 1) :=
  List.drop_eq_getElem_cons h

/-- `l.any p` once the first `i` elements are known to fail `p`. -/
theorem any_drop_step {α} (l : List α) (p : α → Bool) (i : Nat) (h : i < l.length) (hp : p l[i] = false) :
    (l.drop (i + 1)).any p = (l.drop i).any p := by
  rw [drop_cons_get l i h]; simp [hp]

theorem any_drop_hit {α} (l : List α) (p : α → Bool) (i : Nat) (h : i < l.length) (hp : p l[i] = true) :
    (l.drop i).any p = true := by
  rw [drop_cons_get l i h]; simp [hp]

theorem any_drop_end {α} (l : List α) (p : α → Bool) (i : Nat) (h : l.length ≤ i) : (l.drop i).any p = false := by
  rw [List.drop_eq_nil_of_le h]; rfl

/-! ## Loop specs (each `while` of engine.rs) -/

/-- `targets_a_cap(caps, rev)`. -/
theorem targets_a_cap_spec (caps : Slice CP) (r : RP) :
    WP.spec (tcb.engine.targets_a_cap caps r) (fun b => b = targets caps.val r) := by
  unfold tcb.engine.targets_a_cap
  try unfold tcb.engine.targets_a_cap_loop
  apply loop.spec_decr_nat (measure := fun (j : Std.Usize) => caps.length - j.val)
    (inv := fun j => j.val ≤ caps.length ∧
      (caps.val.drop j.val).any (fun c => decide (tcb.dag.content_hash_pure c = r.target_proof_hash)) = targets caps.val r)
  · intro j ⟨hle, hinv⟩
    unfold tcb.engine.targets_a_cap_loop.body
    try dsimp only
    by_cases hlt : j.val < caps.length
    · have hc : j < Slice.len caps := by show j.val < (Slice.len caps).val; rw [Slice.len_val]; exact hlt
      obtain ⟨x, hx, hxv⟩ := eq_ok_of_spec (Slice.index_usize_spec caps j hlt)
      simp only [hc, ↓reduceIte, hx, bind_ok, bind_tc_ok, tcb.dag.content_hash]
      by_cases hp : tcb.dag.content_hash_pure x = r.target_proof_hash
      · have hhit := any_drop_hit caps.val (fun c => decide (tcb.dag.content_hash_pure c = r.target_proof_hash)) j.val hlt
          (by rw [← hxv]; simp [hp])
        simp [hp, ← hinv, hhit]
      · obtain ⟨j2, hj2, hj2v⟩ := eq_ok_of_spec (Usize.add_spec (x := j) (y := 1#usize) (by scalar_tac))
        have hj2e : j2.val = j.val + 1 := by scalar_tac
        have hstep := any_drop_step caps.val (fun c => decide (tcb.dag.content_hash_pure c = r.target_proof_hash)) j.val hlt
          (by rw [← hxv]; simp [hp])
        simp [hp, hj2, hj2e, hstep, hinv]
        constructor <;> omega
    · have hc : ¬ (j < Slice.len caps) := by show ¬ (j.val < (Slice.len caps).val); rw [Slice.len_val]; exact hlt
      have hend := any_drop_end caps.val (fun c => decide (tcb.dag.content_hash_pure c = r.target_proof_hash)) j.val (by omega)
      simp [hc, ← hinv, hend]
  · exact ⟨by simp, by simp [targets]⟩

/-- A generic "scan a slice, stop at the first hit" loop: the shape of any_cap_revoked and consent_revoked. -/
theorem any_cap_revoked_spec (caps : Slice CP) (revs : Slice RP) (rk : VK) :
    WP.spec (tcb.engine.any_cap_revoked caps revs rk) (fun b => b = revoked rk caps.val revs.val) := by
  unfold tcb.engine.any_cap_revoked
  try unfold tcb.engine.any_cap_revoked_loop
  apply loop.spec_decr_nat (measure := fun (k : Std.Usize) => revs.length - k.val)
    (inv := fun k => k.val ≤ revs.length ∧
      (revs.val.drop k.val).any (fun r => tcb.engine.verify_revocation_sig_pure r rk && targets caps.val r) =
        revoked rk caps.val revs.val)
  · intro k ⟨hle, hinv⟩
    unfold tcb.engine.any_cap_revoked_loop.body
    try dsimp only
    by_cases hlt : k.val < revs.length
    · have hc : k < Slice.len revs := by show k.val < (Slice.len revs).val; rw [Slice.len_val]; exact hlt
      obtain ⟨x, hx, hxv⟩ := eq_ok_of_spec (Slice.index_usize_spec revs k hlt)
      simp only [hc, ↓reduceIte, hx, bind_ok, bind_tc_ok, tcb.engine.verify_revocation_sig]
      by_cases hs : tcb.engine.verify_revocation_sig_pure x rk = true
      · obtain ⟨b, hb, hbv⟩ := eq_ok_of_spec (targets_a_cap_spec caps x)
        by_cases ht : targets caps.val x = true
        · have hhit := any_drop_hit revs.val (fun r => tcb.engine.verify_revocation_sig_pure r rk && targets caps.val r)
            k.val hlt (by rw [← hxv]; simp [hs, ht])
          simp [hs, hb, hbv, ht, ← hinv, hhit]
        · obtain ⟨k2, hk2, hk2v⟩ := eq_ok_of_spec (Usize.add_spec (x := k) (y := 1#usize) (by scalar_tac))
          have hk2e : k2.val = k.val + 1 := by scalar_tac
          have hstep := any_drop_step revs.val (fun r => tcb.engine.verify_revocation_sig_pure r rk && targets caps.val r)
            k.val hlt (by rw [← hxv]; simp [hs, ht])
          simp [hs, hb, hbv, ht, hk2, hk2e, hstep, hinv]
          constructor <;> omega
      · obtain ⟨k2, hk2, hk2v⟩ := eq_ok_of_spec (Usize.add_spec (x := k) (y := 1#usize) (by scalar_tac))
        have hk2e : k2.val = k.val + 1 := by scalar_tac
        have hstep := any_drop_step revs.val (fun r => tcb.engine.verify_revocation_sig_pure r rk && targets caps.val r)
          k.val hlt (by rw [← hxv]; simp [hs])
        simp [hs, hk2, hk2e, hstep, hinv]
        constructor <;> omega
    · have hc : ¬ (k < Slice.len revs) := by show ¬ (k.val < (Slice.len revs).val); rw [Slice.len_val]; exact hlt
      have hend := any_drop_end revs.val (fun r => tcb.engine.verify_revocation_sig_pure r rk && targets caps.val r)
        k.val (by omega)
      simp [hc, ← hinv, hend]
  · exact ⟨by simp, by simp [revoked]⟩

/-- `consent_revoked(c, revs, root_key)`. -/
theorem consent_revoked_spec (c : CR) (revs : Slice RP) (rk : VK) :
    WP.spec (tcb.engine.consent_revoked c revs rk) (fun b => b = consentRevoked rk revs.val c) := by
  unfold tcb.engine.consent_revoked
  cases hrev : c.revocable
  · simp [consentRevoked, hrev]
  simp only [hrev, Bool.not_true, Bool.false_eq_true, ↓reduceIte]
  try unfold tcb.engine.consent_revoked_loop
  apply loop.spec_decr_nat (measure := fun (k : Std.Usize) => revs.length - k.val)
    (inv := fun k => k.val ≤ revs.length ∧
      (revs.val.drop k.val).any (fun r => decide (r.target_proof_hash = c.consent_id) &&
        tcb.engine.verify_revocation_sig_pure r rk) = consentRevoked rk revs.val c)
  · intro k ⟨hle, hinv⟩
    unfold tcb.engine.consent_revoked_loop.body
    try dsimp only
    by_cases hlt : k.val < revs.length
    · have hc : k < Slice.len revs := by show k.val < (Slice.len revs).val; rw [Slice.len_val]; exact hlt
      obtain ⟨x, hx, hxv⟩ := eq_ok_of_spec (Slice.index_usize_spec revs k hlt)
      simp only [hc, ↓reduceIte, hx, bind_ok, bind_tc_ok, tcb.engine.verify_revocation_sig]
      by_cases hp : (decide (x.target_proof_hash = c.consent_id) && tcb.engine.verify_revocation_sig_pure x rk) = true
      · have hhit := any_drop_hit revs.val (fun r => decide (r.target_proof_hash = c.consent_id) &&
            tcb.engine.verify_revocation_sig_pure r rk) k.val hlt (by rw [← hxv]; exact hp)
        simp only [Bool.and_eq_true, decide_eq_true_eq] at hp
        simp [hp, ← hinv, hhit]
      · obtain ⟨k2, hk2, hk2v⟩ := eq_ok_of_spec (Usize.add_spec (x := k) (y := 1#usize) (by scalar_tac))
        have hk2e : k2.val = k.val + 1 := by scalar_tac
        have hstep := any_drop_step revs.val (fun r => decide (r.target_proof_hash = c.consent_id) &&
            tcb.engine.verify_revocation_sig_pure r rk) k.val hlt (by rw [← hxv]; simpa using hp)
        simp at hp
        by_cases ht : x.target_proof_hash = c.consent_id
        · simp [ht, hp ht, hk2, hk2e, hstep, hinv]
          constructor <;> omega
        · simp [ht, hk2, hk2e, hstep, hinv]
          constructor <;> omega
    · have hc : ¬ (k < Slice.len revs) := by show ¬ (k.val < (Slice.len revs).val); rw [Slice.len_val]; exact hlt
      have hend := any_drop_end revs.val (fun r => decide (r.target_proof_hash = c.consent_id) &&
        tcb.engine.verify_revocation_sig_pure r rk) k.val (by omega)
      simp [hc, ← hinv, hend]
  · exact ⟨by simp, by simp [consentRevoked, hrev]⟩

/-- consent::verify_consent: `Ok` exactly when `consentRecordOk`. -/
theorem verify_consent_spec (c : CR) (actor res : Std.Array Std.U8 32#usize) (req now : Std.U64) :
    WP.spec (tcb.consent.verify_consent c actor res req now)
      (fun r => isOkR r = consentRecordOk c actor res req now) := by
  unfold tcb.consent.verify_consent
  simp only [tcb.consent.grantor_key_id, tcb.consent.ConsentRecord.compute_consent_id,
    tcb.consent.consent_signature_ok, bind_ok, bind_tc_ok, lift]
  -- every check is a plain `if`: split them in code order and let simp evaluate both sides
  repeat' (first | split | skip)
  all_goals (simp_all [isOkR, consentRecordOk] <;> (try scalar_tac) <;> (try omega))

/-! ## Layer 4 loop, Layer 2 loop, `verify` (these index `Vec`s; their library lemmas are named in `first` blocks) -/

/-- Generic: indexing a `Vec` in bounds returns the element. -/
theorem vec_index_ok {α} [Inhabited α] (v : alloc.vec.Vec α) (i : Std.Usize) (h : i.val < v.length) :
    ∃ x, alloc.vec.Vec.index_usize v i = ok x ∧ x = v.val[i.val] := by
  first
    | exact eq_ok_of_spec (alloc.vec.Vec.index_usize_spec v i h)
    | exact ⟨_, by simp [alloc.vec.Vec.index_usize, h], rfl⟩

theorem has_valid_consent_spec (a : CA) (rk : VK) (now : Std.U64) :
    WP.spec (tcb.engine.has_valid_consent a rk now) (fun b => b = hasConsent a rk now) := by
  unfold tcb.engine.has_valid_consent
  try unfold tcb.engine.has_valid_consent_loop
  apply loop.spec_decr_nat (measure := fun (k : Std.Usize) => (consL a).length - k.val)
    (inv := fun k => k.val ≤ (consL a).length ∧
      ((consL a).drop k.val).any (fun c => consentRecordOk c a.actor_id a.resource_hash a.required_rights now &&
        !consentRevoked rk (revsL a) c) = hasConsent a rk now)
  · intro k ⟨hle, hinv⟩
    unfold tcb.engine.has_valid_consent_loop.body
    try dsimp only
    by_cases hlt : k.val < (consL a).length
    · obtain ⟨x, hx, hxv⟩ := vec_index_ok a.consent_proofs k hlt
      obtain ⟨r, hr, hrv⟩ := eq_ok_of_spec (verify_consent_spec x a.actor_id a.resource_hash a.required_rights now)
      have hcr := consent_revoked_spec x (Slice.from (revsL a) (by first | exact a.revocation_proofs.property | scalar_tac)) rk
      obtain ⟨b, hb, hbv⟩ := eq_ok_of_spec hcr
      have hp_def : ((consL a)[k.val]'hlt) = x := hxv.symm
      obtain ⟨k2, hk2, hk2v⟩ := eq_ok_of_spec (Usize.add_spec (x := k) (y := 1#usize) (by scalar_tac))
      have hk2e : k2.val = k.val + 1 := by scalar_tac
      by_cases hp : (consentRecordOk x a.actor_id a.resource_hash a.required_rights now &&
          !consentRevoked rk (revsL a) x) = true
      · have hhit := any_drop_hit (consL a) (fun c => consentRecordOk c a.actor_id a.resource_hash a.required_rights now &&
          !consentRevoked rk (revsL a) c) k.val hlt (by rw [hp_def]; exact hp)
        simp_all [consL, revsL, isOkR, core.result.Result.is_ok, alloc.vec.Vec.deref, Slice.from_val]
      · have hstep := any_drop_step (consL a) (fun c => consentRecordOk c a.actor_id a.resource_hash a.required_rights now &&
          !consentRevoked rk (revsL a) c) k.val hlt (by rw [hp_def]; simpa using hp)
        simp_all [consL, revsL, isOkR, core.result.Result.is_ok, alloc.vec.Vec.deref, Slice.from_val]
        all_goals (first | omega | scalar_tac | skip)
    · have hend := any_drop_end (consL a) (fun c => consentRecordOk c a.actor_id a.resource_hash a.required_rights now &&
          !consentRevoked rk (revsL a) c) k.val (by omega)
      simp_all [consL, alloc.vec.Vec.len]
  · exact ⟨by simp, by simp [hasConsent]⟩

/-- The Layer-2 loop and what follows it. -/
theorem verify_loop_spec (a : CA) (rk : VK) (now : Std.U64) (found : Bool) (i : Std.Usize)
    (hi : i.val ≤ (capsL a).length) :
    WP.spec (tcb.engine.verify_loop a rk now found i) (fun d => isPermit d =
      (((capsL a).drop i.val).all (capOk a rk now) &&
       (found || ((capsL a).drop i.val).any (isActor a)) && tailOk a rk now)) := by
  unfold tcb.engine.verify_loop
  apply loop.spec_decr_nat (measure := fun (x : Bool × Std.Usize) => (capsL a).length - x.2.val)
    (inv := fun x => x.2.val ≤ (capsL a).length ∧
      (((capsL a).drop x.2.val).all (capOk a rk now) && (x.1 || ((capsL a).drop x.2.val).any (isActor a)) &&
        tailOk a rk now) =
      (((capsL a).drop i.val).all (capOk a rk now) && (found || ((capsL a).drop i.val).any (isActor a)) &&
        tailOk a rk now))
  · rintro ⟨fd, j⟩ ⟨hle, hinv⟩
    unfold tcb.engine.verify_loop.body
    try dsimp only
    by_cases hlt : j.val < (capsL a).length
    · obtain ⟨x, hx, hxv⟩ := vec_index_ok a.capability_proofs j hlt
      have hdrop := drop_cons_get (capsL a) j.val hlt
      obtain ⟨j2, hj2, hj2v⟩ := eq_ok_of_spec (Usize.add_spec (x := j) (y := 1#usize) (by scalar_tac))
      have hj2e : j2.val = j.val + 1 := by scalar_tac
      rw [← hxv] at hdrop
      simp only [hdrop, List.all_cons, List.any_cons] at hinv
      by_cases ha : x.subject_id = a.actor_id
      · simp_all [capsL, capOk, capPasses, isActor, chainOk, capsSlice, isOkR, tcb.dag.validate_chain,
          alloc.vec.Vec.deref, Slice.from_val, lift]
        all_goals (first | omega | scalar_tac | (split <;> simp_all [isPermit]) | skip)
      · simp_all [capsL, capOk, isActor]
        all_goals (first | omega | scalar_tac | skip)
    · have hend : (capsL a).drop j.val = [] := List.drop_eq_nil_of_le (by omega)
      simp only [hend, List.all_nil, List.any_nil, Bool.or_false, Bool.true_and] at hinv
      obtain ⟨r, hr, hrv⟩ := eq_ok_of_spec (any_cap_revoked_spec
        (Slice.from (capsL a) (by first | exact a.capability_proofs.property | scalar_tac))
        (Slice.from (revsL a) (by first | exact a.revocation_proofs.property | scalar_tac)) rk)
      obtain ⟨hc, hcv, hcvv⟩ := eq_ok_of_spec (has_valid_consent_spec a rk now)
      simp_all [capsL, revsL, tailOk, isPermit, alloc.vec.Vec.len, alloc.vec.Vec.deref, Slice.from_val]
      all_goals (first | omega | (split <;> simp_all [isPermit]) | skip)
  · exact ⟨hi, rfl⟩

/-! ## Main theorems -/

/-- Total correctness: `verify` returns (no panic, no divergence) and permits exactly when the spec holds. -/
theorem verify_spec (a : CA) (rk : VK) (now : Std.U64) :
    WP.spec (tcb.engine.verify a rk now) (fun d => isPermit d = permits a rk now) := by
  unfold tcb.engine.verify
  simp only [tcb.types.CanonicalAction.verify_binding, bind_ok, bind_tc_ok]
  cases hb : tcb.types.CanonicalAction.verify_binding_pure a
  · simp [permits, hb, isPermit]
  by_cases he : capsL a = []
  · simp_all [permits, isPermit, capsL, alloc.vec.Vec.is_empty, alloc.vec.Vec.len]
  · have hl := verify_loop_spec a rk now false 0#usize (by simp)
    simp_all [permits, capsL, alloc.vec.Vec.is_empty, alloc.vec.Vec.len]
    first
      | exact hl
      | (apply WP.spec_mono hl; intro d hd; rw [hd]; cases h : (capsL a) <;> simp_all [capsL])

/-- (1) `verify_refines`: whatever the extracted `verify` returns permits exactly when the spec does. -/
theorem verify_refines (a : CA) (rk : VK) (now : Std.U64) (d : tcb.types.Decision)
    (h : tcb.engine.verify a rk now = ok d) : isPermit d = permits a rk now := by
  have hs := verify_spec a rk now
  rw [h] at hs
  exact (WP.spec_ok d).mp hs

/-- (2) No panic, no divergence: `verify` always returns `ok`, with the spec's verdict. -/
theorem verify_no_panic (a : CA) (rk : VK) (now : Std.U64) :
    ∃ d, tcb.engine.verify a rk now = ok d ∧ isPermit d = permits a rk now :=
  eq_ok_of_spec (verify_spec a rk now)

/-- (3) Determinism: two runs on the same inputs return the same decision. -/
theorem verify_deterministic (a : CA) (rk : VK) (now : Std.U64) (d1 d2 : tcb.types.Decision)
    (h1 : tcb.engine.verify a rk now = ok d1) (h2 : tcb.engine.verify a rk now = ok d2) : d1 = d2 := by
  have h := h1.symm.trans h2
  first
    | exact Result.ok.inj h
    | simpa using h
    | (injection h)
    | (have := congrArg Result.match h; simpa using this)

/-- (4) The verdict depends only on the spec's inputs: same `permits`, same Permit/Deny. -/
theorem verify_verdict_function (a a' : CA) (rk : VK) (now : Std.U64) (d d' : tcb.types.Decision)
    (h : tcb.engine.verify a rk now = ok d) (h' : tcb.engine.verify a' rk now = ok d')
    (hp : permits a rk now = permits a' rk now) : isPermit d = isPermit d' := by
  rw [verify_refines a rk now d h, verify_refines a' rk now d' h', hp]

/-! ## Non-vacuity: both verdicts are reachable -/

/-- Deny witness: a broken binding is denied, whatever else holds. -/
theorem witness_deny_binding (a : CA) (rk : VK) (now : Std.U64)
    (hb : tcb.types.CanonicalAction.verify_binding_pure a = false) :
    ∃ d, tcb.engine.verify a rk now = ok d ∧ isPermit d = false := by
  obtain ⟨d, hd, hdv⟩ := verify_no_panic a rk now
  exact ⟨d, hd, by rw [hdv]; simp [permits, hb]⟩

/-- Permit witness: whenever the spec holds, the extracted `verify` returns `Permit`. -/
theorem witness_permit (a : CA) (rk : VK) (now : Std.U64) (hp : permits a rk now = true) :
    tcb.engine.verify a rk now = ok .Permit := by
  obtain ⟨d, hd, hdv⟩ := verify_no_panic a rk now
  rw [hd]
  cases d with
  | Permit => rfl
  | Deny r => simp [isPermit, hp] at hdv

end authgate_kernel.engine_refine
