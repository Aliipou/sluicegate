-- formal/aeneas-engine/Refinement.lean
-- Second, independent refinement of sluicegate `tcb::engine::verify_with` on protocol v2 (branch
-- proof/engine-verify-v2; the workflow prints the sha256 of the proved files): the Charon/Aeneas extraction of the
-- REAL Rust function, against a Lean spec. `engine::verify` only unpacks the host's TrustedState into
-- (min_epoch, revs) and calls `verify_with`.
--
-- Spec (`permits`), in code order: Layer 0 the action, every cap and every consent are version 2; Layer 1 binding; non-empty bundle; Layer 2 every cap issued to the actor passes
-- resource, expiry, epoch >= the HOST min epoch, validate_chain, rights; some cap is issued to the actor; Layer 3 no
-- root-signed v2 revocation in the HOST list targets the content hash of a bundled cap; Layer 4 if consent is
-- required, some consent passes verify_consent, its grantor passes the D-29 anchor (opaque here, verified by Verus) and it
-- is not revoked (a revocable consent is revoked by a root-signed v2 revocation naming its consent_id).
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
def consL (a : CA) : List CR := a.consent_proofs.val

/-- Layer 0: protocol version 2 everywhere (`PROTOCOL_VERSION`) and the Ed25519 algorithm id (`SIG_ALG_ED25519 = 1`,
D-27) on every capability and consent. -/
def capFmt (c : CP) : Bool := decide (c.version = 2#u8) && decide (c.sig_alg = 1#u8)
def consFmt (c : CR) : Bool := decide (c.version = 2#u8) && decide (c.sig_alg = 1#u8)

def versionsOk (a : CA) : Bool :=
  decide (a.version = 2#u8) && (capsL a).all capFmt && (consL a).all consFmt

/-- `validate_chain(cap, &action.capability_proofs, root_key, min_epoch, now)` is `Ok` (D3: it takes the `Vec`). -/
def chainOk (a : CA) (rk : VK) (me now : Std.U64) (c : CP) : Bool :=
  isOkR (tcb.dag.validate_chain_pure c a.capability_proofs rk me now)

def isActor (a : CA) (c : CP) : Bool := decide (c.subject_id = a.actor_id)

/-- Layer 2 for one cap issued to the actor, in code order: resource, expiry, epoch, chain, rights. -/
def capPasses (a : CA) (rk : VK) (me now : Std.U64) (c : CP) : Bool :=
  decide (c.resource_hash = a.resource_hash) && decide (now.val < c.expiry.val) &&
  decide (me.val ≤ c.epoch.val) && chainOk a rk me now c &&
  decide ((c.rights &&& a.required_rights) = a.required_rights)

def capOk (a : CA) (rk : VK) (me now : Std.U64) (c : CP) : Bool := !isActor a c || capPasses a rk me now c

/-- `verify_revocation_sig`: a v2 revocation whose signature the root key verifies (oracle). -/
def revOk (r : RP) (rk : VK) : Bool :=
  decide (r.version = 2#u8) && decide (r.sig_alg = 1#u8) && tcb.engine.revocation_signature_ok_pure r rk

/-- Layer 3: some cap's content hash is the revocation's target. -/
def targets (caps : List CP) (r : RP) : Bool :=
  caps.any (fun c => decide (tcb.dag.content_hash_pure c = r.target_proof_hash))

def revoked (rk : VK) (caps : List CP) (revs : List RP) : Bool :=
  revs.any (fun r => revOk r rk && targets caps r)

/-- consent::verify_consent is `Ok`, in code order. -/
def consentRecordOk (c : CR) (actor res : Std.Array Std.U8 32#usize) (req now : Std.U64) : Bool :=
  decide (c.grantor = tcb.consent.grantor_key_id_pure c) && decide (c.grantee = actor) &&
  decide (c.resource_hash = res) && decide ((c.rights &&& req) = req) &&
  (decide (c.expires_at = 0#u64) || decide (now.val < c.expires_at.val)) &&
  decide (c.consent_id = tcb.consent.ConsentRecord.compute_consent_id_pure c) &&
  tcb.consent.consent_signature_ok_pure c

def consentRevoked (rk : VK) (revs : List RP) (c : CR) : Bool :=
  c.revocable && revs.any (fun r => decide (r.target_proof_hash = c.consent_id) && revOk r rk)

/-- Layer 4. D-29: the grantor anchor `consent_grantor_authorised` is OPAQUE here (its body is verified by Verus). -/
def hasConsent (a : CA) (rk : VK) (me : Std.U64) (revs : List RP) (now : Std.U64) : Bool :=
  (consL a).any (fun c => consentRecordOk c a.actor_id a.resource_hash a.required_rights now &&
    tcb.engine.consent_grantor_authorised_pure c a rk me now && !consentRevoked rk revs c)

/-- What happens after the Layer-2 loop: actor cap present, Layer 3, Layer 4 (revocations: the HOST list). -/
def tailOk (a : CA) (rk : VK) (me : Std.U64) (revs : List RP) (now : Std.U64) : Bool :=
  !revoked rk (capsL a) revs && (!a.requires_consent || hasConsent a rk me revs now)

/-- **The spec.** `engine::verify_with a rk me revs now` permits exactly when this holds; `me` and `revs` are the
host's TrustedState (protocol v2: the action carries neither). -/
def permits (a : CA) (rk : VK) (me : Std.U64) (revs : List RP) (now : Std.U64) : Bool :=
  versionsOk a && tcb.types.CanonicalAction.verify_binding_pure a && !(capsL a).isEmpty &&
  (capsL a).all (capOk a rk me now) && (capsL a).any (isActor a) && tailOk a rk me revs now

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

/-- `verify_revocation_sig(rev, root_key)`: version check (translated) + signature oracle. -/
theorem verify_revocation_sig_spec (r : RP) (rk : VK) :
    WP.spec (tcb.engine.verify_revocation_sig r rk) (fun b => b = revOk r rk) := by
  unfold tcb.engine.verify_revocation_sig
  simp only [tcb.engine.revocation_signature_ok, tcb.types.PROTOCOL_VERSION, tcb.types.SIG_ALG_ED25519, bind_ok, bind_tc_ok]
  by_cases hv : r.version = 2#u8 <;> by_cases ha : r.sig_alg = 1#u8 <;> simp_all [revOk]

/-- `all_caps_v2(caps)` / `all_consents_v2(cs)`: generic "every element has version 2" scan. -/
theorem all_caps_v2_spec (caps : Slice CP) :
    WP.spec (tcb.engine.all_caps_v2 caps) (fun b => b = caps.val.all capFmt) := by
  unfold tcb.engine.all_caps_v2
  try unfold tcb.engine.all_caps_v2_loop
  apply loop.spec_decr_nat (measure := fun (j : Std.Usize) => caps.length - j.val)
    (inv := fun j => j.val ≤ caps.length ∧
      (caps.val.drop j.val).all capFmt = caps.val.all capFmt)
  · intro j ⟨hle, hinv⟩
    unfold tcb.engine.all_caps_v2_loop.body
    try dsimp only
    by_cases hlt : j.val < caps.length
    · have hc : j < Slice.len caps := by show j.val < (Slice.len caps).val; rw [Slice.len_val]; exact hlt
      obtain ⟨x, hx, hxv⟩ := eq_ok_of_spec (Slice.index_usize_spec caps j hlt)
      have hdrop := drop_cons_get caps.val j.val hlt
      rw [← hxv] at hdrop
      rw [hdrop] at hinv
      by_cases hv : (decide (x.version = 2#u8) && decide (x.sig_alg = 1#u8)) = true
      · obtain ⟨j2, hj2, hj2v⟩ := eq_ok_of_spec (Usize.add_spec (x := j) (y := 1#usize) (by scalar_tac))
        have hj2e : j2.val = j.val + 1 := by scalar_tac
        simp_all [tcb.types.PROTOCOL_VERSION, tcb.types.SIG_ALG_ED25519, capFmt, consFmt]
        constructor <;> omega
      · simp_all [tcb.types.PROTOCOL_VERSION, tcb.types.SIG_ALG_ED25519, capFmt, consFmt]
    · have hc : ¬ (j < Slice.len caps) := by show ¬ (j.val < (Slice.len caps).val); rw [Slice.len_val]; exact hlt
      have hend : caps.val.drop j.val = [] := List.drop_eq_nil_of_le (by omega)
      simp_all
  · exact ⟨by simp, by simp⟩

theorem all_consents_v2_spec (cs : Slice CR) :
    WP.spec (tcb.engine.all_consents_v2 cs) (fun b => b = cs.val.all consFmt) := by
  unfold tcb.engine.all_consents_v2
  try unfold tcb.engine.all_consents_v2_loop
  apply loop.spec_decr_nat (measure := fun (j : Std.Usize) => cs.length - j.val)
    (inv := fun j => j.val ≤ cs.length ∧
      (cs.val.drop j.val).all consFmt = cs.val.all consFmt)
  · intro j ⟨hle, hinv⟩
    unfold tcb.engine.all_consents_v2_loop.body
    try dsimp only
    by_cases hlt : j.val < cs.length
    · have hc : j < Slice.len cs := by show j.val < (Slice.len cs).val; rw [Slice.len_val]; exact hlt
      obtain ⟨x, hx, hxv⟩ := eq_ok_of_spec (Slice.index_usize_spec cs j hlt)
      have hdrop := drop_cons_get cs.val j.val hlt
      rw [← hxv] at hdrop
      rw [hdrop] at hinv
      by_cases hv : (decide (x.version = 2#u8) && decide (x.sig_alg = 1#u8)) = true
      · obtain ⟨j2, hj2, hj2v⟩ := eq_ok_of_spec (Usize.add_spec (x := j) (y := 1#usize) (by scalar_tac))
        have hj2e : j2.val = j.val + 1 := by scalar_tac
        simp_all [tcb.types.PROTOCOL_VERSION, tcb.types.SIG_ALG_ED25519, capFmt, consFmt]
        constructor <;> omega
      · simp_all [tcb.types.PROTOCOL_VERSION, tcb.types.SIG_ALG_ED25519, capFmt, consFmt]
    · have hc : ¬ (j < Slice.len cs) := by show ¬ (j.val < (Slice.len cs).val); rw [Slice.len_val]; exact hlt
      have hend : cs.val.drop j.val = [] := List.drop_eq_nil_of_le (by omega)
      simp_all
  · exact ⟨by simp, by simp⟩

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
      (revs.val.drop k.val).any (fun r => revOk r rk && targets caps.val r) =
        revoked rk caps.val revs.val)
  · intro k ⟨hle, hinv⟩
    unfold tcb.engine.any_cap_revoked_loop.body
    try dsimp only
    by_cases hlt : k.val < revs.length
    · have hc : k < Slice.len revs := by show k.val < (Slice.len revs).val; rw [Slice.len_val]; exact hlt
      obtain ⟨x, hx, hxv⟩ := eq_ok_of_spec (Slice.index_usize_spec revs k hlt)
      obtain ⟨sv, hsv, hsvv⟩ := eq_ok_of_spec (verify_revocation_sig_spec x rk)
      simp only [hc, ↓reduceIte, hx, bind_ok, bind_tc_ok, hsv]
      by_cases hs : revOk x rk = true
      · obtain ⟨b, hb, hbv⟩ := eq_ok_of_spec (targets_a_cap_spec caps x)
        by_cases ht : targets caps.val x = true
        · have hhit := any_drop_hit revs.val (fun r => revOk r rk && targets caps.val r)
            k.val hlt (by rw [← hxv]; simp [hs, ht])
          simp [hs, hb, hbv, ht, ← hinv, hhit]
        · obtain ⟨k2, hk2, hk2v⟩ := eq_ok_of_spec (Usize.add_spec (x := k) (y := 1#usize) (by scalar_tac))
          have hk2e : k2.val = k.val + 1 := by scalar_tac
          have hstep := any_drop_step revs.val (fun r => revOk r rk && targets caps.val r)
            k.val hlt (by rw [← hxv]; simp [hs, ht])
          simp [hs, hb, hbv, ht, hk2, hk2e, hstep, hinv]
          constructor <;> omega
      · obtain ⟨k2, hk2, hk2v⟩ := eq_ok_of_spec (Usize.add_spec (x := k) (y := 1#usize) (by scalar_tac))
        have hk2e : k2.val = k.val + 1 := by scalar_tac
        have hstep := any_drop_step revs.val (fun r => revOk r rk && targets caps.val r)
          k.val hlt (by rw [← hxv]; simp [hs])
        simp [hs, hk2, hk2e, hstep, hinv]
        constructor <;> omega
    · have hc : ¬ (k < Slice.len revs) := by show ¬ (k.val < (Slice.len revs).val); rw [Slice.len_val]; exact hlt
      have hend := any_drop_end revs.val (fun r => revOk r rk && targets caps.val r)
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
        revOk r rk) = consentRevoked rk revs.val c)
  · intro k ⟨hle, hinv⟩
    unfold tcb.engine.consent_revoked_loop.body
    try dsimp only
    by_cases hlt : k.val < revs.length
    · have hc : k < Slice.len revs := by show k.val < (Slice.len revs).val; rw [Slice.len_val]; exact hlt
      obtain ⟨x, hx, hxv⟩ := eq_ok_of_spec (Slice.index_usize_spec revs k hlt)
      obtain ⟨sv, hsv, hsvv⟩ := eq_ok_of_spec (verify_revocation_sig_spec x rk)
      simp only [hc, ↓reduceIte, hx, bind_ok, bind_tc_ok, hsv]
      by_cases hp : (decide (x.target_proof_hash = c.consent_id) && revOk x rk) = true
      · have hhit := any_drop_hit revs.val (fun r => decide (r.target_proof_hash = c.consent_id) &&
            revOk r rk) k.val hlt (by rw [← hxv]; exact hp)
        simp only [Bool.and_eq_true, decide_eq_true_eq] at hp
        simp [hp, ← hinv, hhit]
      · obtain ⟨k2, hk2, hk2v⟩ := eq_ok_of_spec (Usize.add_spec (x := k) (y := 1#usize) (by scalar_tac))
        have hk2e : k2.val = k.val + 1 := by scalar_tac
        have hstep := any_drop_step revs.val (fun r => decide (r.target_proof_hash = c.consent_id) &&
            revOk r rk) k.val hlt (by rw [← hxv]; simpa using hp)
        simp at hp
        by_cases ht : x.target_proof_hash = c.consent_id
        · simp [ht, hp ht, hk2, hk2e, hstep, hinv]
          constructor <;> omega
        · simp [ht, hk2, hk2e, hstep, hinv]
          constructor <;> omega
    · have hc : ¬ (k < Slice.len revs) := by show ¬ (k.val < (Slice.len revs).val); rw [Slice.len_val]; exact hlt
      have hend := any_drop_end revs.val (fun r => decide (r.target_proof_hash = c.consent_id) &&
        revOk r rk) k.val (by omega)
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

theorem has_valid_consent_spec (a : CA) (rk : VK) (me : Std.U64) (revs : Slice RP) (now : Std.U64) :
    WP.spec (tcb.engine.has_valid_consent a rk me revs now) (fun b => b = hasConsent a rk me revs.val now) := by
  unfold tcb.engine.has_valid_consent
  try unfold tcb.engine.has_valid_consent_loop
  apply loop.spec_decr_nat (measure := fun (k : Std.Usize) => (consL a).length - k.val)
    (inv := fun k => k.val ≤ (consL a).length ∧
      ((consL a).drop k.val).any (fun c => consentRecordOk c a.actor_id a.resource_hash a.required_rights now &&
        tcb.engine.consent_grantor_authorised_pure c a rk me now && !consentRevoked rk revs.val c) = hasConsent a rk me revs.val now)
  · intro k ⟨hle, hinv⟩
    unfold tcb.engine.has_valid_consent_loop.body
    try dsimp only
    by_cases hlt : k.val < (consL a).length
    · obtain ⟨x, hx, hxv⟩ := vec_index_ok a.consent_proofs k hlt
      obtain ⟨r, hr, hrv⟩ := eq_ok_of_spec (verify_consent_spec x a.actor_id a.resource_hash a.required_rights now)
      have hcr := consent_revoked_spec x revs rk
      obtain ⟨b, hb, hbv⟩ := eq_ok_of_spec hcr
      have hp_def : ((consL a)[k.val]'hlt) = x := hxv.symm
      obtain ⟨k2, hk2, hk2v⟩ := eq_ok_of_spec (Usize.add_spec (x := k) (y := 1#usize) (by scalar_tac))
      have hk2e : k2.val = k.val + 1 := by scalar_tac
      by_cases hp : (consentRecordOk x a.actor_id a.resource_hash a.required_rights now &&
          tcb.engine.consent_grantor_authorised_pure x a rk me now && !consentRevoked rk revs.val x) = true
      · have hhit := any_drop_hit (consL a) (fun c => consentRecordOk c a.actor_id a.resource_hash a.required_rights now &&
          tcb.engine.consent_grantor_authorised_pure c a rk me now && !consentRevoked rk revs.val c) k.val hlt (by rw [hp_def]; exact hp)
        simp_all [consL, isOkR, core.result.Result.is_ok, alloc.vec.Vec.deref, Slice.from_val, tcb.engine.consent_grantor_authorised]
      · have hstep := any_drop_step (consL a) (fun c => consentRecordOk c a.actor_id a.resource_hash a.required_rights now &&
          tcb.engine.consent_grantor_authorised_pure c a rk me now && !consentRevoked rk revs.val c) k.val hlt (by rw [hp_def]; simpa using hp)
        simp_all [consL, isOkR, core.result.Result.is_ok, alloc.vec.Vec.deref, Slice.from_val, tcb.engine.consent_grantor_authorised]
        all_goals (first | omega | scalar_tac | skip)
    · have hend := any_drop_end (consL a) (fun c => consentRecordOk c a.actor_id a.resource_hash a.required_rights now &&
          tcb.engine.consent_grantor_authorised_pure c a rk me now && !consentRevoked rk revs.val c) k.val (by omega)
      simp_all [consL, alloc.vec.Vec.len]
  · exact ⟨by simp, by simp [hasConsent]⟩

/-- The Layer-2 loop and what follows it. -/
theorem verify_with_loop_spec (a : CA) (rk : VK) (me : Std.U64) (revs : Slice RP) (now : Std.U64) (found : Bool)
    (i : Std.Usize) (hi : i.val ≤ (capsL a).length) :
    WP.spec (tcb.engine.verify_with_loop a rk me revs now found i) (fun d => isPermit d =
      (((capsL a).drop i.val).all (capOk a rk me now) &&
       (found || ((capsL a).drop i.val).any (isActor a)) && tailOk a rk me revs.val now)) := by
  unfold tcb.engine.verify_with_loop
  apply loop.spec_decr_nat (measure := fun (x : Bool × Std.Usize) => (capsL a).length - x.2.val)
    (inv := fun x => x.2.val ≤ (capsL a).length ∧
      (((capsL a).drop x.2.val).all (capOk a rk me now) && (x.1 || ((capsL a).drop x.2.val).any (isActor a)) &&
        tailOk a rk me revs.val now) =
      (((capsL a).drop i.val).all (capOk a rk me now) && (found || ((capsL a).drop i.val).any (isActor a)) &&
        tailOk a rk me revs.val now))
  · rintro ⟨fd, j⟩ ⟨hle, hinv⟩
    unfold tcb.engine.verify_with_loop.body
    try dsimp only
    by_cases hlt : j.val < (capsL a).length
    · obtain ⟨x, hx, hxv⟩ := vec_index_ok a.capability_proofs j hlt
      have hdrop := drop_cons_get (capsL a) j.val hlt
      obtain ⟨j2, hj2, hj2v⟩ := eq_ok_of_spec (Usize.add_spec (x := j) (y := 1#usize) (by scalar_tac))
      have hj2e : j2.val = j.val + 1 := by scalar_tac
      rw [← hxv] at hdrop
      simp only [hdrop, List.all_cons, List.any_cons] at hinv
      by_cases ha : x.subject_id = a.actor_id
      · simp_all [capsL, capOk, capPasses, isActor, chainOk, isOkR, tcb.dag.validate_chain,
          alloc.vec.Vec.deref, Slice.from_val, lift]
        all_goals (first | omega | scalar_tac | (split <;> simp_all [isPermit]) | skip)
      · simp_all [capsL, capOk, isActor]
        all_goals (first | omega | scalar_tac | skip)
    · have hend : (capsL a).drop j.val = [] := List.drop_eq_nil_of_le (by omega)
      simp only [hend, List.all_nil, List.any_nil, Bool.or_false, Bool.true_and] at hinv
      obtain ⟨r, hr, hrv⟩ := eq_ok_of_spec (any_cap_revoked_spec
        (Slice.from (capsL a) (by first | exact a.capability_proofs.property | scalar_tac)) revs rk)
      obtain ⟨hc, hcv, hcvv⟩ := eq_ok_of_spec (has_valid_consent_spec a rk me revs now)
      simp_all [capsL, tailOk, isPermit, alloc.vec.Vec.len, alloc.vec.Vec.deref, Slice.from_val]
      all_goals (first | omega | (split <;> simp_all [isPermit]) | skip)
  · exact ⟨hi, rfl⟩

/-! ## Main theorems -/

/-- Total correctness: `verify_with` returns (no panic, no divergence) and permits exactly when the spec holds. -/
theorem verify_spec (a : CA) (rk : VK) (me : Std.U64) (revs : Slice RP) (now : Std.U64) :
    WP.spec (tcb.engine.verify_with a rk me revs now) (fun d => isPermit d = permits a rk me revs.val now) := by
  unfold tcb.engine.verify_with
  obtain ⟨vc, hvc, hvcv⟩ := eq_ok_of_spec (all_caps_v2_spec
    (Slice.from (capsL a) (by first | exact a.capability_proofs.property | scalar_tac)))
  obtain ⟨vn, hvn, hvnv⟩ := eq_ok_of_spec (all_consents_v2_spec
    (Slice.from (consL a) (by first | exact a.consent_proofs.property | scalar_tac)))
  simp only [tcb.types.CanonicalAction.verify_binding, tcb.types.PROTOCOL_VERSION, tcb.types.SIG_ALG_ED25519, bind_ok, bind_tc_ok]
  by_cases hv : versionsOk a = false
  · simp_all [permits, versionsOk, isPermit, capsL, consL, alloc.vec.Vec.deref, Slice.from_val]
    all_goals (first | (split <;> simp_all [isPermit, versionsOk]) | skip)
  · simp only [Bool.not_eq_false] at hv
    cases hb : tcb.types.CanonicalAction.verify_binding_pure a
    · simp_all [permits, versionsOk, isPermit, capsL, consL, alloc.vec.Vec.deref, Slice.from_val]
    by_cases he : capsL a = []
    · simp_all [permits, versionsOk, isPermit, capsL, consL, alloc.vec.Vec.is_empty, alloc.vec.Vec.len,
        alloc.vec.Vec.deref, Slice.from_val]
    · have hl := verify_with_loop_spec a rk me revs now false 0#usize (by simp)
      simp_all [permits, versionsOk, capsL, consL, alloc.vec.Vec.is_empty, alloc.vec.Vec.len,
        alloc.vec.Vec.deref, Slice.from_val]
      first
        | exact hl
        | (apply WP.spec_mono hl; intro d hd; rw [hd]; cases h : (capsL a) <;> simp_all [capsL])

/-- (1) `verify_refines`: whatever the extracted `verify_with` returns permits exactly when the spec does. -/
theorem verify_refines (a : CA) (rk : VK) (me : Std.U64) (revs : Slice RP) (now : Std.U64) (d : tcb.types.Decision)
    (h : tcb.engine.verify_with a rk me revs now = ok d) : isPermit d = permits a rk me revs.val now := by
  have hs := verify_spec a rk me revs now
  rw [h] at hs
  exact (WP.spec_ok d).mp hs

/-- (2) No panic, no divergence: `verify_with` always returns `ok`, with the spec's verdict. -/
theorem verify_no_panic (a : CA) (rk : VK) (me : Std.U64) (revs : Slice RP) (now : Std.U64) :
    ∃ d, tcb.engine.verify_with a rk me revs now = ok d ∧ isPermit d = permits a rk me revs.val now :=
  eq_ok_of_spec (verify_spec a rk me revs now)

/-- (3) Determinism: two runs on the same inputs return the same decision. -/
theorem verify_deterministic (a : CA) (rk : VK) (me : Std.U64) (revs : Slice RP) (now : Std.U64)
    (d1 d2 : tcb.types.Decision)
    (h1 : tcb.engine.verify_with a rk me revs now = ok d1) (h2 : tcb.engine.verify_with a rk me revs now = ok d2) :
    d1 = d2 := by
  have h := h1.symm.trans h2
  first
    | exact Result.ok.inj h
    | simpa using h
    | (injection h)
    | (have := congrArg Result.match h; simpa using this)

/-- (4) The verdict depends only on the spec's inputs: same `permits`, same Permit/Deny. -/
theorem verify_verdict_function (a a' : CA) (rk : VK) (me : Std.U64) (revs : Slice RP) (now : Std.U64)
    (d d' : tcb.types.Decision)
    (h : tcb.engine.verify_with a rk me revs now = ok d) (h' : tcb.engine.verify_with a' rk me revs now = ok d')
    (hp : permits a rk me revs.val now = permits a' rk me revs.val now) : isPermit d = isPermit d' := by
  rw [verify_refines a rk me revs now d h, verify_refines a' rk me revs now d' h', hp]

/-! ## Non-vacuity: both verdicts are reachable, and the v2 gate is real -/

/-- Deny witness: a broken binding is denied, whatever else holds. -/
theorem witness_deny_binding (a : CA) (rk : VK) (me : Std.U64) (revs : Slice RP) (now : Std.U64)
    (hb : tcb.types.CanonicalAction.verify_binding_pure a = false) :
    ∃ d, tcb.engine.verify_with a rk me revs now = ok d ∧ isPermit d = false := by
  obtain ⟨d, hd, hdv⟩ := verify_no_panic a rk me revs now
  exact ⟨d, hd, by rw [hdv]; simp [permits, hb]⟩

/-- Deny witness (protocol v2): a v1 action is denied, whatever else holds. -/
theorem witness_deny_v1 (a : CA) (rk : VK) (me : Std.U64) (revs : Slice RP) (now : Std.U64)
    (hv : a.version = 1#u8) :
    ∃ d, tcb.engine.verify_with a rk me revs now = ok d ∧ isPermit d = false := by
  obtain ⟨d, hd, hdv⟩ := verify_no_panic a rk me revs now
  exact ⟨d, hd, by rw [hdv]; simp [permits, versionsOk, hv]⟩

/-- Permit witness: whenever the spec holds, the extracted `verify_with` returns `Permit`. -/
theorem witness_permit (a : CA) (rk : VK) (me : Std.U64) (revs : Slice RP) (now : Std.U64)
    (hp : permits a rk me revs.val now = true) :
    tcb.engine.verify_with a rk me revs now = ok .Permit := by
  obtain ⟨d, hd, hdv⟩ := verify_no_panic a rk me revs now
  rw [hd]
  cases d with
  | Permit => rfl
  | Deny r => simp [isPermit, hp] at hdv

end authgate_kernel.engine_refine
