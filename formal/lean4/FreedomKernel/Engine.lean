-- formal/lean4/FreedomKernel/Engine.lean
-- Model of authgate-kernel/src/tcb/engine.rs `verify` (layers 1-4) and the top-level
-- soundness theorem: Permit => every guarantee in tcb/README.md's invariant table.
--
-- WHAT THIS IS: a hand-written model of the control flow (Bool fields stand for the checks that
-- need cryptography: binding hash, consent signature validity, revocation signature validity).
-- The chain check `chainOk` is a parameter; `chain_bridge` ties it to Chain.walk's proved
-- guarantees. It is NOT the Rust source; conformance of this model to engine.rs is checked
-- separately by tests (see status/APPROACHES.md), not proved here.
import Chain

namespace FreedomKernel.Engine
open FreedomKernel.Chain

structure Cap where
  proofHash : Nat
  subject   : Nat
  resource  : Nat
  rights    : BitVec 64
  expiry    : Nat
  epoch     : Nat

structure Consent where
  id        : Nat
  valid     : Bool   -- verify_consent(...).is_ok(): actor/resource/rights/time/signature all fine
  revocable : Bool
  grantor   : Nat    -- identity of the consenting party
  resource  : Nat    -- the resource the consent covers
  rights    : BitVec 64

structure Rev where
  sigOk  : Bool      -- root signature verifies
  target : Nat

structure Action where
  actor          : Nat
  resource       : Nat
  required       : BitVec 64
  caps           : List Cap
  revs           : List Rev
  minEpoch       : Nat
  requiresConsent : Bool
  consents       : List Consent
  bindingOk      : Bool   -- action.verify_binding()

/-- A valid root-signed revocation hits `h`. -/
def revoked (a : Action) (h : Nat) : Bool :=
  a.revs.any fun r => r.sigOk && r.target == h

/-- Layer 2 per-capability check (resource, expiry, epoch, chain, rights sufficiency). -/
def capOk (a : Action) (now : Nat) (chainOk : Cap → Bool) (c : Cap) : Bool :=
  c.resource == a.resource && decide (now ≤ c.expiry) && decide (a.minEpoch ≤ c.epoch)
    && chainOk c && ((c.rights &&& a.required) == a.required)

/-- `RIGHT_CONSENT_GRANT` (types.rs: `1 << 8`). -/
def CONSENT_GRANT : BitVec 64 := 256#64

/-- engine.rs `consent_grantor_authorised`: the trust anchor for consent. The grantor must differ from the actor and be the
    subject of a bundled proof over the SAME resource that carries `RIGHT_CONSENT_GRANT`, holds every right the consent
    grants, and chains to the root (`chainOk`). -/
def grantorAuthorised (chainOk : Cap → Bool) (a : Action) (k : Consent) : Bool :=
  k.grantor != a.actor &&
    a.caps.any fun g => g.subject == k.grantor && g.resource == k.resource &&
      (g.rights &&& CONSENT_GRANT) != 0#64 && ((g.rights &&& k.rights) == k.rights) && chainOk g

/-- Layer 4. -/
def consentOk (chainOk : Cap → Bool) (a : Action) : Bool :=
  !a.requiresConsent ||
    a.consents.any fun c => c.valid && grantorAuthorised chainOk a c && !(c.revocable && revoked a c.id)

/-- engine.rs `verify`: true iff Decision::Permit. -/
def verify (chainOk : Cap → Bool) (now : Nat) (a : Action) : Bool :=
  a.bindingOk && !a.caps.isEmpty &&
  (a.caps.filter (·.subject == a.actor)).all (capOk a now chainOk) &&
  (a.caps.any (·.subject == a.actor)) &&
  !(a.caps.any fun c => revoked a c.proofHash) &&
  consentOk chainOk a

/-- Permit => all of the guarantees below. -/
theorem permit_sound (chainOk : Cap → Bool) (now : Nat) (a : Action)
    (h : verify chainOk now a = true) :
    a.bindingOk = true ∧
    (∃ c ∈ a.caps, c.subject = a.actor) ∧
    (∀ c ∈ a.caps, c.subject = a.actor →
        c.resource = a.resource ∧ now ≤ c.expiry ∧ a.minEpoch ≤ c.epoch ∧
        chainOk c = true ∧ NoExcess a.required c.rights) ∧
    (∀ c ∈ a.caps, revoked a c.proofHash = false) ∧
    (a.requiresConsent = true →
        ∃ k ∈ a.consents, k.valid = true ∧ ¬ (k.revocable = true ∧ revoked a k.id = true) ∧
          k.grantor ≠ a.actor ∧
          ∃ g ∈ a.caps, g.subject = k.grantor ∧ g.resource = k.resource ∧ (g.rights &&& CONSENT_GRANT) ≠ 0#64 ∧
            NoExcess k.rights g.rights ∧ chainOk g = true) := by
  unfold verify at h
  simp only [Bool.and_eq_true, Bool.not_eq_true', List.all_eq_true, List.any_eq_true,
    List.mem_filter, beq_iff_eq, decide_eq_true_eq, Bool.not_eq_true] at h
  obtain ⟨⟨⟨⟨⟨hb, _⟩, hall⟩, hany⟩, hrev⟩, hcons⟩ := h
  refine ⟨hb, ?_, ?_, ?_, ?_⟩
  · obtain ⟨c, hc, hs⟩ := hany; exact ⟨c, hc, hs⟩
  · intro c hc hs
    have := hall c ⟨hc, hs⟩
    unfold capOk at this
    simp only [Bool.and_eq_true, beq_iff_eq, decide_eq_true_eq] at this
    obtain ⟨⟨⟨⟨hr, he⟩, hep⟩, hch⟩, hrt⟩ := this
    refine ⟨hr, he, hep, hch, ?_⟩
    -- (c.rights &&& required) = required  =>  required has no bit outside c.rights
    apply noExcess_of_bits
    intro i hi hbit
    have h1 := congrArg (fun x : BitVec 64 => x.getLsbD i) hrt
    simp only [BitVec.getLsbD_and, hbit, Bool.and_true] at h1
    exact h1
  · intro c hc
    have hr' : ∀ x ∈ a.caps, revoked a x.proofHash = false := by simpa using hrev
    exact hr' c hc
  · intro hreq
    unfold consentOk at hcons
    simp only [Bool.or_eq_true, Bool.not_eq_true', List.any_eq_true, Bool.and_eq_true,
      Bool.not_eq_true, Bool.and_eq_false_iff] at hcons
    rcases hcons with hn | ⟨k, hk, ⟨hv, hauth⟩, hnr⟩
    · simp [hreq] at hn
    · unfold grantorAuthorised at hauth
      simp only [Bool.and_eq_true, List.any_eq_true, bne_iff_ne, ne_eq, beq_iff_eq, decide_eq_true_eq] at hauth
      obtain ⟨hne, g, hg, ⟨⟨⟨⟨hgs, hgr⟩, hright⟩, hcover⟩, hchain⟩⟩ := hauth
      refine ⟨k, hk, hv, ?_, hne, g, hg, hgs, hgr, ?_, ?_, hchain⟩
      · rintro ⟨h1, h2⟩
        simp [h1, h2] at hnr
      · exact hright
      · apply noExcess_of_bits
        intro i hi hbit
        have h1 := congrArg (fun x : BitVec 64 => x.getLsbD i) hcover
        simp only [BitVec.getLsbD_and, hbit, Bool.and_true] at h1
        exact h1

/-- Bridge to dag.rs: any chain accepted by `Chain.walk` (the model of validate_chain) is rooted,
    attenuated (leaf rights ⊆ root rights), same-resource, within the epoch / depth bounds, and the leaf and
    root grant are unexpired at `now`. -/
theorem chain_bridge (m now : Nat) (n : Node) (rest : List Node) (r : Node) (h : Nat)
    (hw : walk m now 0 (n :: rest) = some (r, h)) :
    r.isRoot = true ∧ NoExcess n.rights r.rights ∧ n.resource = r.resource ∧
    m ≤ n.epoch ∧ m ≤ r.epoch ∧ h ≤ MAX_CHAIN_DEPTH ∧ now ≤ n.expiry ∧ now ≤ r.expiry := by
  obtain ⟨a, b, c, d, e, f, g, i, _, _⟩ := walk_sound m now (n :: rest) 0 n r h rfl hw
  exact ⟨a, b, c, d, e, by omega, g, i⟩

/-- End to end: if `verify` permits and the chain predicate is realised by `walk`, then the leaf
    capability's rights are bounded by the root grant's rights AND cover the required rights. -/
theorem permit_rights_bounded (chainOk : Cap → Bool) (now : Nat) (a : Action)
    (chains : Cap → List Chain.Node)
    (hreal : ∀ c, chainOk c = true → ∃ n rest r h, chains c = n :: rest ∧ n.rights = c.rights ∧
        walk a.minEpoch now 0 (n :: rest) = some (r, h))
    (hp : verify chainOk now a = true) :
    ∀ c ∈ a.caps, c.subject = a.actor →
      ∃ r : Node, r.isRoot = true ∧ NoExcess c.rights r.rights ∧ NoExcess a.required c.rights := by
  intro c hc hs
  obtain ⟨_, _, hcap, _, _⟩ := permit_sound chainOk now a hp
  obtain ⟨_, _, _, hch, hreq⟩ := hcap c hc hs
  obtain ⟨n, rest, r, h, hcs, hn, hw⟩ := hreal c hch
  obtain ⟨hr, hex, _⟩ := chain_bridge a.minEpoch now n rest r h hw
  exact ⟨r, hr, hn ▸ hex, hreq⟩

end FreedomKernel.Engine
