-- formal/lean4/FreedomKernel/Sequence.lean
-- Model of authgate-kernel/src/tcb/sequence.rs `SequenceContext` (session-scoped rights
-- accumulation).
--
-- WHAT THIS IS: a hand-written model, NOT the Rust source; conformance is not proved here.
-- ABSTRACTED: 32-byte ids are `Nat`; `u64` timestamps are `Nat`; `usize` step counts are `Nat`
-- (no overflow of the Vec length is modelled); `Rights` is `BitVec 64`; the Vec is a `List`
-- with push = append at the end.
-- SCOPE (honest): sequence.rs is documented as OUTSIDE the TCB ("tracks facts, enforces nothing").
-- Nothing here connects `record` to an actual `Decision::Permit` -- the Rust relies on the
-- orchestration layer calling `record` after a Permit and calling `exceeds_limit` before the
-- next action. These theorems are about the tracker's arithmetic only, not about that protocol.
import Chain

namespace FreedomKernel.Sequence
open FreedomKernel.Chain

structure Step where
  actor      : Nat
  resource   : Nat
  rightsUsed : BitVec 64
  timestamp  : Nat

structure Ctx where
  steps       : List Step
  accumulated : BitVec 64

/-- `SequenceContext::new()` (Default). -/
def Ctx.new : Ctx := { steps := [], accumulated := 0 }

/-- `record`: `accumulated |= rights_used; steps.push(..)`. -/
def Ctx.record (c : Ctx) (actor resource : Nat) (r : BitVec 64) (now : Nat) : Ctx :=
  { steps := c.steps ++ [⟨actor, resource, r, now⟩], accumulated := c.accumulated ||| r }

def Ctx.stepCount (c : Ctx) : Nat := c.steps.length

/-- `exceeds_limit`: `(accumulated & !limit) != 0`. -/
def Ctx.exceedsLimit (c : Ctx) (limit : BitVec 64) : Bool :=
  c.accumulated &&& ~~~limit != 0

/-! ### Kani-harness counterparts (INV-SEQ-1..5), now for all inputs -/

/-- INV-SEQ-1 (monotone): recording never removes a bit. -/
theorem record_monotone (c : Ctx) (a r : Nat) (x : BitVec 64) (t : Nat) :
    NoExcess c.accumulated (c.record a r x t).accumulated :=
  noExcess_of_bits fun i _ h => by simp [Ctx.record, BitVec.getLsbD_or, h]

/-- ... and the new accumulated value is exactly the union. -/
theorem record_accumulated (c : Ctx) (a r : Nat) (x : BitVec 64) (t : Nat) :
    (c.record a r x t).accumulated = c.accumulated ||| x := rfl

/-- INV-SEQ-1 (two-step form from a fresh context): result is `r1 ||| r2`. -/
theorem two_records (a r : Nat) (r1 r2 : BitVec 64) (t1 t2 : Nat) :
    ((Ctx.new.record a r r1 t1).record a r r2 t2).accumulated = r1 ||| r2 := by
  simp [Ctx.record, Ctx.new]

/-- INV-SEQ-2: from a fresh context, `exceeds_limit` after one record iff `r & !limit != 0`. -/
theorem exceeds_after_one (a res : Nat) (r limit : BitVec 64) (t : Nat) :
    ((Ctx.new.record a res r t).exceedsLimit limit) = (r &&& ~~~limit != 0) := by
  simp [Ctx.exceedsLimit, Ctx.record, Ctx.new]

/-- INV-SEQ-3: every record adds exactly one step. -/
theorem stepCount_record (c : Ctx) (a r : Nat) (x : BitVec 64) (t : Nat) :
    (c.record a r x t).stepCount = c.stepCount + 1 := by
  simp [Ctx.stepCount, Ctx.record]

/-- INV-SEQ-4: an empty session never exceeds any limit. -/
theorem empty_never_exceeds (limit : BitVec 64) :
    Ctx.new.exceedsLimit limit = false ∧ Ctx.new.accumulated = 0 ∧ Ctx.new.stepCount = 0 := by
  simp [Ctx.exceedsLimit, Ctx.new, Ctx.stepCount]

/-- INV-SEQ-5: recording the same rights twice leaves `accumulated` unchanged (second time)
    but still adds a step. -/
theorem idempotent_rights (c : Ctx) (a r : Nat) (x : BitVec 64) (t : Nat) :
    ((c.record a r x t).record a r x t).accumulated = (c.record a r x t).accumulated ∧
    ((c.record a r x t).record a r x t).stepCount = (c.record a r x t).stepCount + 1 := by
  refine ⟨?_, stepCount_record _ _ _ _ _⟩
  simp [Ctx.record, BitVec.or_assoc]

/-! ### Stronger: the invariant `accumulated = OR of all recorded steps' rights`, and the
    session-limit semantics it buys. -/

def orRights (x : BitVec 64) (l : List Step) : BitVec 64 := l.foldl (fun a s => a ||| s.rightsUsed) x

/-- Representation invariant. -/
def Inv (c : Ctx) : Prop := c.accumulated = orRights 0 c.steps

theorem inv_new : Inv Ctx.new := rfl

theorem inv_record (c : Ctx) (h : Inv c) (a r : Nat) (x : BitVec 64) (t : Nat) :
    Inv (c.record a r x t) := by
  unfold Inv at *
  unfold orRights at *
  simp [Ctx.record, List.foldl_append, h]

theorem orRights_ge (l : List Step) (x : BitVec 64) : NoExcess x (orRights x l) := by
  induction l generalizing x with
  | nil => exact noExcess_refl x
  | cons s t ih =>
    refine noExcess_trans ?_ (ih (x ||| s.rightsUsed))
    exact noExcess_of_bits fun i _ h => by simp [BitVec.getLsbD_or, h]

theorem orRights_mem (l : List Step) (x : BitVec 64) (s : Step) (hs : s ∈ l) :
    NoExcess s.rightsUsed (orRights x l) := by
  induction l generalizing x with
  | nil => simp at hs
  | cons u t ih =>
    rcases List.mem_cons.mp hs with rfl | hm
    · refine noExcess_trans ?_ (orRights_ge t (x ||| s.rightsUsed))
      exact noExcess_of_bits fun i _ h => by simp [BitVec.getLsbD_or, h]
    · exact ih _ hm

theorem orRights_le (l : List Step) (x L : BitVec 64) (hx : NoExcess x L)
    (h : ∀ s ∈ l, NoExcess s.rightsUsed L) : NoExcess (orRights x l) L := by
  induction l generalizing x with
  | nil => exact hx
  | cons s t ih =>
    apply ih
    · exact noExcess_of_bits fun i hi hb => by
        simp only [BitVec.getLsbD_or, Bool.or_eq_true] at hb
        rcases hb with hb | hb
        · exact noExcess_bits hx i hi hb
        · exact noExcess_bits (h s (List.mem_cons_self _ _)) i hi hb
    · exact fun u hu => h u (List.mem_cons_of_mem _ hu)

theorem noExcess_zero (L : BitVec 64) : NoExcess 0 L :=
  noExcess_of_bits fun i _ h => by simp at h

theorem exceeds_false_iff (c : Ctx) (limit : BitVec 64) :
    c.exceedsLimit limit = false ↔ NoExcess c.accumulated limit := by
  simp [Ctx.exceedsLimit, NoExcess]

/-- Session-limit semantics, for any context reachable via `new`/`record` (i.e. satisfying
    `Inv`): the session is within `limit` iff EVERY recorded step used only rights within
    `limit`.  This is the property the policy layer relies on. -/
theorem within_limit_iff (c : Ctx) (hI : Inv c) (limit : BitVec 64) :
    c.exceedsLimit limit = false ↔ ∀ s ∈ c.steps, NoExcess s.rightsUsed limit := by
  rw [exceeds_false_iff]
  constructor
  · intro h s hs
    rw [hI] at h
    exact noExcess_trans (orRights_mem c.steps 0 s hs) h
  · intro h
    rw [hI]
    exact orRights_le c.steps 0 limit (noExcess_zero limit) h

/-- Contrapositive reading: if the limit is exceeded, some recorded step used a right outside it
    (so a read-only session that recorded a write is flagged). -/
theorem exceeds_witness (c : Ctx) (hI : Inv c) (limit : BitVec 64)
    (h : c.exceedsLimit limit = true) : ∃ s ∈ c.steps, ¬ NoExcess s.rightsUsed limit := by
  apply Classical.byContradiction
  intro hn
  have hn' : ∀ s ∈ c.steps, NoExcess s.rightsUsed limit :=
    fun s hs => Classical.byContradiction fun hh => hn ⟨s, hs, hh⟩
  have := (within_limit_iff c hI limit).mpr hn'
  simp [this] at h

end FreedomKernel.Sequence
