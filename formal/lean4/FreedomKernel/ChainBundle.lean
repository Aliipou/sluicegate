-- formal/lean4/FreedomKernel/ChainBundle.lean
-- Bundle-form model of authgate-kernel/src/tcb/dag.rs `validate_chain` (sluicegate main 80b28ed + RT31-1 leaf check:
-- per-node epoch AND expiry, RIGHT_DELEGATE of every parent, parent = first bundle proof whose stored id
-- matches AND whose content hash checks out).
--
-- Why this file exists: `Chain.walk` takes the already-resolved chain as a list. The Rust function takes
-- (leaf, bundle, root_key, min_epoch, now) and looks each parent up in the bundle. `chainOk` below has the
-- Rust input shape, so an Aeneas refinement theorem can target it directly; `chainOk_eq_walk` then carries
-- every `walk` theorem (walk_sound, walk_rights, walk_hops) over to it.
--
-- Crypto oracle (a HYPOTHESIS, i.e. a parameter, not an axiom): every theorem here is universally
-- quantified over `O : Oracle H R`, so nothing about Ed25519 / SHA-256 is assumed beyond "these calls are
-- deterministic functions of their inputs".
import Chain

namespace FreedomKernel.ChainBundle

open FreedomKernel.Chain

inductive Issuer (H : Type) where
  | root
  | delegated (parentHash : H)

/-- Mirror of `tcb::types::CapabilityProof`. `raw : R` carries what only the crypto oracle looks at (signature and
    pubkey bytes; in the Aeneas refinement, the concrete proof itself). -/
structure Proof (H : Type) (R : Type) where
  proofHash : H
  subject : H
  resource : H
  rights : BitVec 64
  expiry : Nat
  epoch : Nat
  issuer : Issuer H
  raw : R

/-- The crypto oracle. `rootSigOk p`: `root_key.verify(signing_message(p), p.signature)` is Ok (the root key is
    fixed per call, so it is folded into the oracle). `delegSigOk p`: `VerifyingKey::from_bytes(p.issuer_pubkey)`
    is Ok AND that key verifies p's signature. `contentOk p`: `content_hash_matches(p)`. `pkHash p`:
    `SHA-256(p.issuer_pubkey)`. -/
structure Oracle (H : Type) (R : Type) where
  rootSigOk : Proof H R → Bool
  delegSigOk : Proof H R → Bool
  contentOk : Proof H R → Bool
  pkHash : Proof H R → H

variable {H R : Type} [DecidableEq H]

/-- dag.rs: `all_proofs.iter().find(|p| p.proof_hash == *parent_hash && content_hash_matches(p))`. -/
def findParent (O : Oracle H R) (bundle : List (Proof H R)) (h : H) : Option (Proof H R) :=
  bundle.find? (fun p => decide (p.proofHash = h) && O.contentOk p)

/-- One iteration of the Rust `loop`, same check order. Terminates by the measure `MAX_CHAIN_DEPTH + 1 - d`
    (the Rust depth guard), not by fuel. -/
def check (O : Oracle H R) (bundle : List (Proof H R)) (m now : Nat) (d : Nat) (c : Proof H R) : Bool :=
  if hd : d > MAX_CHAIN_DEPTH then false
  else if c.epoch < m then false
  else if c.expiry ≤ now then false
  else match c.issuer with
    | .root => O.rootSigOk c
    | .delegated h =>
      if O.delegSigOk c = false then false
      else match findParent O bundle h with
        | none => false
        | some p =>
          if c.resource ≠ p.resource then false
          else if O.pkHash c ≠ p.subject then false
          else if (c.rights &&& ~~~p.rights) ≠ 0 then false
          else if (p.rights &&& DELEGATE) = 0 then false
          else if c.expiry > p.expiry then false   -- D-28
          else if c.epoch < p.epoch then false     -- D-28
          else check O bundle m now (d + 1) p
termination_by MAX_CHAIN_DEPTH + 1 - d

/-- `Model.chainOk`: true iff `validate_chain(leaf, bundle, root_key, min_epoch, now)` returns `Ok(())`.
    First the leaf's own stored id must be its content hash (RT31-1: the signature does not cover `proof_hash`, and
    revocation matches on it), then the walk from depth 0. -/
def chainOk (O : Oracle H R) (bundle : List (Proof H R)) (m now : Nat) (leaf : Proof H R) : Bool :=
  O.contentOk leaf && check O bundle m now 0 leaf

/-! ## Link to the list model `Chain.walk` -/

/-- Node seen by `walk`; `enc` turns a 32-byte hash into the Nat that `Node.resource` holds. -/
def toNode (O : Oracle H R) (enc : H → Nat) (c : Proof H R) (parent : Option (Proof H R)) : Node :=
  { epoch := c.epoch, expiry := c.expiry, resource := enc c.resource, rights := c.rights,
    isRoot := match c.issuer with | .root => true | .delegated _ => false,
    sigOk := match c.issuer with | .root => O.rootSigOk c | .delegated _ => O.delegSigOk c,
    bindsParent := match parent with | some p => decide (O.pkHash c = p.subject) | none => false }

/-- The chain the Rust loop visits, leaf first (at most `f + 1` nodes). -/
def resolve (O : Oracle H R) (enc : H → Nat) (bundle : List (Proof H R)) : Nat → Proof H R → List Node
  | 0, c => [toNode O enc c none]
  | f + 1, c => match c.issuer with
    | .root => [toNode O enc c none]
    | .delegated h => match findParent O bundle h with
      | none => [toNode O enc c none]
      | some p => toNode O enc c (some p) :: resolve O enc bundle f p

theorem resolve_head (O : Oracle H R) (enc : H → Nat) (bundle : List (Proof H R)) (f : Nat) (p : Proof H R) :
    ∃ q tl, resolve O enc bundle f p = toNode O enc p q :: tl := by
  cases f with
  | zero => exact ⟨none, [], rfl⟩
  | succ f =>
    unfold resolve
    cases p.issuer with
    | root => exact ⟨none, [], rfl⟩
    | delegated h =>
      simp only
      split
      · exact ⟨none, [], rfl⟩
      · rename_i p' _; exact ⟨some p', _, rfl⟩

theorem check_eq_walk (O : Oracle H R) (enc : H → Nat) (henc : ∀ a b, enc a = enc b → a = b)
    (bundle : List (Proof H R)) (m now : Nat) :
    ∀ (f d : Nat) (c : Proof H R), MAX_CHAIN_DEPTH + 1 ≤ d + f →
      check O bundle m now d c = (walk m now d (resolve O enc bundle f c)).isSome := by
  intro f
  induction f with
  | zero =>
    intro d c hf
    have hd : d > MAX_CHAIN_DEPTH := by omega
    unfold check; unfold resolve; unfold walk
    simp [hd]
  | succ f ih =>
    intro d c hf
    unfold check
    by_cases hd : d > MAX_CHAIN_DEPTH
    · simp only [hd, dite_true]
      unfold resolve
      cases c.issuer <;> simp only <;> (try split) <;> (unfold walk; simp [hd])
    · simp only [hd, dite_false]
      by_cases he : c.epoch < m
      · simp only [he, if_true]
        unfold resolve
        cases hi : c.issuer <;> simp only <;> (try split) <;> (unfold walk; simp [hd, toNode, he])
      · simp only [he, if_false]
        by_cases hx : c.expiry ≤ now
        · simp only [hx, if_true]
          unfold resolve
          cases hi : c.issuer <;> simp only <;> (try split) <;> (unfold walk; simp [hd, toNode, he, hx])
        · simp only [hx, if_false]
          unfold resolve
          cases hi : c.issuer with
          | root =>
            simp only
            unfold walk
            cases hs : O.rootSigOk c <;> simp [hd, toNode, he, hx, hi, hs]
          | delegated h =>
            simp only
            by_cases hs : O.delegSigOk c = false
            · simp only [hs, if_true]
              split <;> (unfold walk; simp [hd, toNode, he, hx, hi, hs])
            · simp only [hs, if_false]
              cases hp : findParent O bundle h with
              | none =>
                simp only
                unfold walk; simp [hd, toNode, he, hx, hi, hs]
              | some p =>
                simp only
                have hs' : O.delegSigOk c = true := by simpa using hs
                have hrec := ih (d + 1) p (by omega)
                obtain ⟨q, tl, hres⟩ := resolve_head O enc bundle f p
                rw [hres] at hrec ⊢
                conv => rhs; unfold walk
                by_cases hr : c.resource = p.resource
                · have hr' : enc c.resource = enc p.resource := by rw [hr]
                  simp [hd, toNode, he, hx, hi, hs', hr, hr', hrec]
                  by_cases hb : O.pkHash c = p.subject <;>
                    by_cases ha : (c.rights &&& ~~~p.rights) = 0#64 <;>
                    by_cases hg : (p.rights &&& DELEGATE) = 0#64 <;>
                    by_cases hxw : p.expiry < c.expiry <;>
                    by_cases hen : c.epoch < p.epoch <;> simp [hb, ha, hg, hxw, hen]
                · have hr' : enc c.resource ≠ enc p.resource := fun h' => hr (henc _ _ h')
                  simp [hd, toNode, he, hx, hi, hs', hr, hr']

/-- The bundle model accepts exactly when `walk` accepts the chain the Rust loop visits. -/
theorem chainOk_eq_walk (O : Oracle H R) (enc : H → Nat) (henc : ∀ a b, enc a = enc b → a = b)
    (bundle : List (Proof H R)) (m now : Nat) (leaf : Proof H R) :
    chainOk O bundle m now leaf =
      (O.contentOk leaf && (walk m now 0 (resolve O enc bundle (MAX_CHAIN_DEPTH + 1) leaf)).isSome) := by
  show (O.contentOk leaf && check O bundle m now 0 leaf) = _
  rw [check_eq_walk O enc henc bundle m now (MAX_CHAIN_DEPTH + 1) 0 leaf (by omega)]

/-- Everything `walk_sound` gives, for the Rust-shaped input. -/
theorem chainOk_sound (O : Oracle H R) (enc : H → Nat) (henc : ∀ a b, enc a = enc b → a = b)
    (bundle : List (Proof H R)) (m now : Nat) (leaf : Proof H R)
    (hok : chainOk O bundle m now leaf = true) :
    O.contentOk leaf = true ∧ ∃ (r : Node) (h : Nat), r.isRoot = true ∧ NoExcess leaf.rights r.rights ∧ enc leaf.resource = r.resource ∧
      m ≤ leaf.epoch ∧ m ≤ r.epoch ∧ h ≤ MAX_CHAIN_DEPTH ∧ now < leaf.expiry ∧ now < r.expiry ∧
      (0 < h → (r.rights &&& DELEGATE) ≠ 0) := by
  rw [chainOk_eq_walk O enc henc, Bool.and_eq_true] at hok
  obtain ⟨hcontent, hok⟩ := hok
  refine ⟨hcontent, ?_⟩
  have hhead : (resolve O enc bundle (MAX_CHAIN_DEPTH + 1) leaf).head? =
      some (toNode O enc leaf (match leaf.issuer with
        | .root => none
        | .delegated h => findParent O bundle h)) := by
    show (resolve O enc bundle (MAX_CHAIN_DEPTH + 1) leaf).head? = _
    unfold resolve
    cases leaf.issuer with
    | root => rfl
    | delegated h => simp only; split <;> simp_all
  match hw : walk m now 0 (resolve O enc bundle (MAX_CHAIN_DEPTH + 1) leaf) with
  | none => rw [hw] at hok; simp at hok
  | some (r, h) =>
    obtain ⟨h1, h2, h3, h4, h5, h6, h7, h8, _, h10⟩ := walk_sound m now _ 0 _ r h hhead hw
    exact ⟨r, h, h1, h2, h3, h4, h5, by omega, h7, h8, h10⟩

/-! ## Non-vacuity: the oracle hypothesis is satisfiable and both verdicts occur. -/

def okOracle : Oracle Nat Unit := ⟨fun _ => true, fun _ => true, fun _ => true, fun _ => 7⟩

def rootP : Proof Nat Unit := ⟨1, 7, 3, 5#64, 100, 2, .root, ()⟩       -- READ|DELEGATE, delegate-capable
def childP : Proof Nat Unit := ⟨2, 9, 3, 1#64, 100, 2, .delegated 1, ()⟩

theorem witness_permit : chainOk okOracle [rootP, childP] 1 50 childP = true := by simp (config := {decide := true}) [chainOk, check, findParent, okOracle, rootP, childP, MAX_CHAIN_DEPTH, DELEGATE]
theorem witness_deny_expired : chainOk okOracle [rootP, childP] 1 101 childP = false := by simp (config := {decide := true}) [chainOk, check, findParent, okOracle, rootP, childP, MAX_CHAIN_DEPTH, DELEGATE]
theorem witness_deny_no_delegate :
    chainOk okOracle [{ rootP with rights := 1#64 }, childP] 1 50 childP = false := by simp (config := {decide := true}) [chainOk, check, findParent, okOracle, rootP, childP, MAX_CHAIN_DEPTH, DELEGATE]
theorem witness_deny_bad_sig :
    chainOk { okOracle with delegSigOk := fun _ => false } [rootP, childP] 1 50 childP = false := by simp (config := {decide := true}) [chainOk, check, findParent, okOracle, rootP, childP, MAX_CHAIN_DEPTH, DELEGATE]

/-- RT31-1: the leaf's stored id is not its content hash (the parent's is): denied, whatever else holds. -/
theorem witness_deny_leaf_relabel :
    chainOk { okOracle with contentOk := fun p => decide (p.proofHash ≠ 2) } [rootP, childP] 1 50 childP = false := by simp (config := {decide := true}) [chainOk, check, findParent, okOracle, rootP, childP, MAX_CHAIN_DEPTH, DELEGATE]

/-- D-28: a child that outlives its parent is denied. -/
theorem witness_deny_expiry_widening :
    chainOk okOracle [rootP, { childP with expiry := 200 }] 1 50 { childP with expiry := 200 } = false := by simp (config := {decide := true}) [chainOk, check, findParent, okOracle, rootP, childP, MAX_CHAIN_DEPTH, DELEGATE]

/-- D-28: a child from an older epoch than its parent is denied (even though it meets `min_epoch`). -/
theorem witness_deny_epoch_regression :
    chainOk okOracle [rootP, { childP with epoch := 1 }] 1 50 { childP with epoch := 1 } = false := by simp (config := {decide := true}) [chainOk, check, findParent, okOracle, rootP, childP, MAX_CHAIN_DEPTH, DELEGATE]

/-- Child claims WRITE (bit 1) that the parent (READ|DELEGATE) lacks: the attenuation check denies. -/
theorem witness_deny_attenuation :
    chainOk okOracle [rootP, { childP with rights := 3#64 }] 1 50 { childP with rights := 3#64 } = false := by simp (config := {decide := true}) [chainOk, check, findParent, okOracle, rootP, childP, MAX_CHAIN_DEPTH, DELEGATE]

end FreedomKernel.ChainBundle
