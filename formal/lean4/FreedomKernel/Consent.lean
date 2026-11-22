-- formal/lean4/FreedomKernel/Consent.lean
-- Model of authgate-kernel/src/tcb/consent.rs `verify_consent`, and a bridge to Engine.lean's
-- `Consent.valid` field (engine.rs Layer 4).
--
-- WHAT THIS IS: a hand-written model, NOT the Rust source. Conformance of the model to the Rust is
-- not proved here (it is checked by tests / review).
-- ABSTRACTED:
--   * 32-byte identities / hashes are `Nat`; equality of byte arrays is `Nat` equality.
--   * u64 `expires_at` / `now` are unbounded `Nat` (no overflow possible: only `<` and `= 0`).
--   * `Rights` is `BitVec 64`, as in Engine.lean / Chain.lean.
--   * Cryptography is Bool fields on the record:
--       grantorIdOk : `c.grantor == SHA-256(c.grantor_pubkey)`
--       idOk        : `c.consent_id == c.compute_consent_id()`
--       sigOk       : `VerifyingKey::from_bytes(pubkey)` succeeds AND the ed25519 signature
--                     verifies over `signing_message()` (both failures give the same reason string)
--     No claim is made that a Bool field really reflects SHA-256 / ed25519; that is the
--     cryptographic assumption.
--   * Error reasons are Strings; `none` = Ok(()).
import Engine

namespace FreedomKernel.Consent
open FreedomKernel.Chain

structure Record where
  grantor     : Nat      -- identity of the consenting party (used by the engine's grantor-authority check)
  grantorIdOk : Bool
  grantee     : Nat
  resource    : Nat
  rights      : BitVec 64
  expiresAt   : Nat      -- 0 = never expires
  revocable   : Bool
  idOk        : Bool
  sigOk       : Bool
  consentId   : Nat

/-- consent.rs `verify_consent`, checks in the Rust order 1..7.  `none` = Ok(()). -/
def verifyConsent (c : Record) (actor resource : Nat) (required : BitVec 64) (now : Nat) :
    Option String :=
  if c.grantorIdOk = false then some "consent grantor identity mismatch"
  else if c.grantee ≠ actor then some "consent not granted to this actor"
  else if c.resource ≠ resource then some "consent resource mismatch"
  else if (c.rights &&& required) ≠ required then some "consent does not cover required rights"
  else if c.expiresAt ≠ 0 ∧ c.expiresAt < now then some "consent has expired"
  else if c.idOk = false then some "consent id mismatch"
  else if c.sigOk = false then some "consent signature invalid"
  else none

/-- `verify_consent(..).is_ok()`. -/
def valid (c : Record) (actor resource : Nat) (required : BitVec 64) (now : Nat) : Bool :=
  (verifyConsent c actor resource required now).isNone

/-- Exact characterisation: accepted iff every documented condition holds. -/
theorem verifyConsent_none_iff (c : Record) (actor resource : Nat) (required : BitVec 64)
    (now : Nat) :
    verifyConsent c actor resource required now = none ↔
      (c.grantorIdOk = true ∧ c.grantee = actor ∧ c.resource = resource ∧
        (c.rights &&& required) = required ∧ (c.expiresAt = 0 ∨ now ≤ c.expiresAt) ∧
        c.idOk = true ∧ c.sigOk = true) := by
  constructor
  · intro h
    unfold verifyConsent at h
    have g1 : c.grantorIdOk = true := by
      apply Classical.byContradiction; intro hh
      have : c.grantorIdOk = false := by simpa using hh
      simp [this] at h
    have g2 : c.grantee = actor := by
      apply Classical.byContradiction; intro hh; simp [g1, hh] at h
    have g3 : c.resource = resource := by
      apply Classical.byContradiction; intro hh; simp [g1, g2, hh] at h
    have g4 : (c.rights &&& required) = required := by
      apply Classical.byContradiction; intro hh; simp [g1, g2, g3, hh] at h
    have g5 : ¬ (c.expiresAt ≠ 0 ∧ c.expiresAt < now) := by
      intro hh; simp [g1, g2, g3, g4, hh] at h
    have g6 : c.idOk = true := by
      apply Classical.byContradiction; intro hh
      have : c.idOk = false := by simpa using hh
      simp [g1, g2, g3, g4, g5, this] at h
    have g7 : c.sigOk = true := by
      apply Classical.byContradiction; intro hh
      have : c.sigOk = false := by simpa using hh
      simp [g1, g2, g3, g4, g5, g6, this] at h
    exact ⟨g1, g2, g3, g4, by omega, g6, g7⟩
  · rintro ⟨h1, h2, h3, h4, h5, h6, h7⟩
    unfold verifyConsent
    have h5' : ¬ (c.expiresAt ≠ 0 ∧ c.expiresAt < now) := by omega
    simp [h1, h2, h3, h4, h5', h6, h7]

/-- Soundness: an accepted consent satisfies every documented condition. -/
theorem verifyConsent_sound (c : Record) (actor resource : Nat) (required : BitVec 64) (now : Nat)
    (h : verifyConsent c actor resource required now = none) :
    c.grantorIdOk = true ∧ c.grantee = actor ∧ c.resource = resource ∧
    NoExcess required c.rights ∧ (c.expiresAt = 0 ∨ now ≤ c.expiresAt) ∧
    c.idOk = true ∧ c.sigOk = true := by
  obtain ⟨g1, g2, g3, g4, g5, g6, g7⟩ := (verifyConsent_none_iff c actor resource required now).mp h
  refine ⟨g1, g2, g3, ?_, g5, g6, g7⟩
  apply noExcess_of_bits
  intro i hi hbit
  have h1 := congrArg (fun x : BitVec 64 => x.getLsbD i) g4
  simp only [BitVec.getLsbD_and, hbit, Bool.and_true] at h1
  exact h1

/-- Order: the (expensive) signature check is last -- a record failing any structural check is
    rejected with that check's reason even when its signature is also bad. -/
theorem sig_checked_last (c : Record) (actor resource : Nat) (required : BitVec 64) (now : Nat)
    (hg : c.grantorIdOk = true) (hw : c.grantee ≠ actor) :
    verifyConsent c actor resource required now = some "consent not granted to this actor" := by
  unfold verifyConsent
  simp [hg, hw]

/-- Zero expiry means "never expires": the time condition disappears. -/
theorem zero_expiry_never_expires (c : Record) (actor resource : Nat) (required : BitVec 64)
    (now : Nat) (h0 : c.expiresAt = 0) :
    verifyConsent c actor resource required now = none ↔
      (c.grantorIdOk = true ∧ c.grantee = actor ∧ c.resource = resource ∧
        (c.rights &&& required) = required ∧ c.idOk = true ∧ c.sigOk = true) := by
  rw [verifyConsent_none_iff]
  constructor
  · rintro ⟨g1, g2, g3, g4, _, g6, g7⟩; exact ⟨g1, g2, g3, g4, g6, g7⟩
  · rintro ⟨g1, g2, g3, g4, g6, g7⟩; exact ⟨g1, g2, g3, g4, Or.inl h0, g6, g7⟩

/-! ### Bridge to Engine.lean -/

/-- The Engine.lean `Consent` induced by a record in the context of an action. Engine's `valid`
    is exactly `verify_consent(..).is_ok()`; `revocable` and `id` are the record's. -/
def toEngine (actor resource : Nat) (required : BitVec 64) (now : Nat) (c : Record) :
    FreedomKernel.Engine.Consent :=
  { id := c.consentId, valid := valid c actor resource required now, revocable := c.revocable,
    grantor := c.grantor, resource := c.resource, rights := c.rights }

/-- Bridge: if Engine's Layer-4 predicate accepts the engine-level consents built from records
    `rs`, then some actual record passed `verifyConsent` (so all conditions of
    `verifyConsent_sound` hold), is not (revocable and revoked), AND its grantor is authorised
    (grantor differs from the actor; a bundled proof over the same resource carries the consent-grant
    right, covers the consent's rights and chains to the root). -/
theorem consentOk_bridge (chainOk : FreedomKernel.Engine.Cap → Bool)
    (a : FreedomKernel.Engine.Action) (rs : List Record) (now : Nat)
    (hcs : a.consents = rs.map (toEngine a.actor a.resource a.required now))
    (hreq : a.requiresConsent = true)
    (h : FreedomKernel.Engine.consentOk chainOk a = true) :
    ∃ c ∈ rs, verifyConsent c a.actor a.resource a.required now = none ∧
      ¬ (c.revocable = true ∧ FreedomKernel.Engine.revoked a c.consentId = true) ∧
      FreedomKernel.Engine.grantorAuthorised chainOk a (toEngine a.actor a.resource a.required now c) = true := by
  unfold FreedomKernel.Engine.consentOk at h
  simp only [Bool.or_eq_true, Bool.not_eq_true', List.any_eq_true, Bool.and_eq_true,
    Bool.not_eq_true, Bool.and_eq_false_iff, hreq] at h
  rcases h with h | ⟨k, hk, ⟨hv, hauth⟩, hnr⟩
  · simp at h
  · rw [hcs] at hk
    obtain ⟨c, hc, rfl⟩ := List.mem_map.mp hk
    refine ⟨c, hc, ?_, ?_, hauth⟩
    · simpa [toEngine, valid] using hv
    · rintro ⟨h1, h2⟩
      simp [toEngine, h1, h2] at hnr

end FreedomKernel.Consent
