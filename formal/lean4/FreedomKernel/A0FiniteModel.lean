-- formal/lean4/FreedomKernel/A0FiniteModel.lean
-- A finite, NON-TRIVIAL model of the book's whole axiom set (A0 theological axioms plus the
-- ownership ontology), with three entities: two humans and one machine.
--
-- Why this file exists. OntologicalRootModel.lean shows that the two A0 ownership axioms are
-- not contradictory, but (a) its domain is `Entity` with a `String` id, so it is not finite,
-- (b) it interprets `Owns` as empty, and (c) it covers only two of the book's axioms. An
-- empty `Owns` cannot satisfy the ontology axiom "every machine has an identifiable human
-- owner", so that model says nothing about the axiom set the stack actually starts from.
-- Here every axiom of FORMAL-CORE (A0, A1 Tawhid, A2 Ma'ad, the seven ontology axioms) is
-- a field of `BookAxioms`, and `bookModel` satisfies all of them with a real ownership edge
-- (the human owns the machine), a real delegation and a real act.
--
-- WHAT THIS ESTABLISHES, EXACTLY: the axiom set is satisfiable, hence consistent relative to
-- Lean's logic (if Lean is consistent, no contradiction follows from these axioms). It does
-- NOT establish that the axioms are true, that God exists or does not, that humans have free
-- will, or anything about the hereafter. `OwnedByGod`, `UltAuth`, `Ans`, `Final` and
-- `Hidden` are uninterpreted predicates; the model picks *an* interpretation, not *the*
-- interpretation. The "hidden" part of A2 is epistemic (no agent can compute the final
-- time) and is not expressible in this first-order setting; `Hidden` is a bare predicate.
--
-- It also shows (`CoreAxioms`, `coreModel_without_a0`) that the ownership ontology the
-- kernel relies on is satisfiable in a model where no A0 predicate holds of anything: the
-- A0-free core does not need A0 to be consistent. And `no_human_owns_human_from_a0` shows
-- the ontology axiom `o_no_human_owns_human` is *derivable* from A0 (so with A0 it is
-- redundant, without A0 it must be assumed on its own).
--
-- Self-contained, core Lean only, no `sorry`, no `axiom` declarations. Mutants that must
-- fail are in formal/lean4/mutants/ (see the README there).

namespace FreedomKernel.A0FiniteModel

/-- The book's axiom set (FORMAL-CORE, "The book's existing formalization") as a structure
over abstract carriers: entities `E`, resources `R`, times `T`, acts `X`. -/
structure BookAxioms (E R T X : Type) where
  Person : E → Prop
  Machine : E → Prop
  OwnedByGod : E → Prop
  Owns : E → E → Prop
  OwnsRes : E → R → Prop
  UltAuth : E → E → Prop
  Does : E → X → Prop
  Ans : E → X → T → Prop
  Final : T → Prop
  Hidden : T → Prop
  HasPropertyRights : E → Prop
  MachineScope : E → R → Prop
  ExplicitDelegation : E → E → R → Prop
  DelegatedProperty : E → R → Prop
  -- A0: theological axioms (uninterpreted)
  a0_owned_by_god : ∀ h, Person h → OwnedByGod h
  a0_exclusive : ∀ o h, Person h → OwnedByGod h → ¬ Owns o h
  -- A1 Tawhid: no human has ultimate authority over another
  a1_tawhid : ∀ a b, Person a → Person b → ¬ UltAuth a b
  -- A2 Ma'ad: there is a final, hidden time and every act is answerable at it
  a2_final : ∃ t, Final t ∧ Hidden t
  a2_answerable : ∀ a x t, Does a x → Final t → Ans a x t
  -- Ownership ontology
  o_disjoint : ∀ e, Person e → Machine e → False
  o_no_human_owns_human : ∀ h1 h2, Person h1 → Person h2 → h1 ≠ h2 → ¬ Owns h1 h2
  o_rights : ∀ h, Person h → HasPropertyRights h
  o_machine_owner : ∀ m, Machine m → ∃ h, Person h ∧ Owns h m
  o_scope : ∀ m r, Machine m → MachineScope m r → ∃ h, Person h ∧ Owns h m ∧ OwnsRes h r
  o_machine_not_own_human : ∀ m h, Machine m → Person h → ¬ Owns m h
  o_delegated : ∀ m r, DelegatedProperty m r →
    Machine m ∧ ∃ h, Person h ∧ Owns h m ∧ OwnsRes h r ∧ ExplicitDelegation h m r

/-- The domain: two humans (so "no human owns another human" has a case with distinct
persons to check) and one machine. -/
inductive Ent | human | human2 | machine
  deriving DecidableEq, Repr

inductive Res | file
  deriving DecidableEq, Repr

inductive Time | now | last
  deriving DecidableEq, Repr

inductive Act | write
  deriving DecidableEq, Repr

/-- The domain is finite: this list contains every entity. -/
def allEnt : List Ent := [Ent.human, Ent.human2, Ent.machine]

theorem allEnt_complete (e : Ent) : e ∈ allEnt := by
  cases e <;> simp [allEnt]

-- Interpretation (Bool-valued, so every field is decided by evaluation).
def person : Ent → Bool | .machine => false | _ => true
def machine : Ent → Bool | .machine => true | _ => false
def owns : Ent → Ent → Bool
  | .human, .machine => true
  | _, _ => false
def ownsRes : Ent → Res → Bool | .human, .file => true | _, _ => false
def mscope : Ent → Res → Bool | .machine, .file => true | _, _ => false
def deleg : Ent → Ent → Res → Bool | .human, .machine, .file => true | _, _, _ => false
def delegated : Ent → Res → Bool | .machine, .file => true | _, _ => false
def does : Ent → Act → Bool | .human, .write => true | _, _ => false
def final : Time → Bool | .now => false | .last => true

/-- The model. Every field is proved by case analysis over the finite carriers. -/
def bookModel : BookAxioms Ent Res Time Act where
  Person e := person e = true
  Machine e := machine e = true
  OwnedByGod e := person e = true
  Owns a b := owns a b = true
  OwnsRes a r := ownsRes a r = true
  UltAuth _ _ := False
  Does a x := does a x = true
  Ans _ _ t := final t = true
  Final t := final t = true
  Hidden _ := True
  HasPropertyRights e := person e = true
  MachineScope m r := mscope m r = true
  ExplicitDelegation a m r := deleg a m r = true
  DelegatedProperty m r := delegated m r = true
  a0_owned_by_god := fun _ hp => hp
  a0_exclusive := by
    intro o h hp _ ho
    cases o <;> cases h <;> simp [person, owns] at hp ho
  a1_tawhid := fun _ _ _ _ hu => hu
  a2_final := ⟨Time.last, rfl, trivial⟩
  a2_answerable := fun _ _ _ _ hf => hf
  o_disjoint := by
    intro e hp hm
    cases e <;> simp [person, machine] at hp hm
  o_no_human_owns_human := by
    intro h1 h2 hp1 hp2 _ ho
    cases h1 <;> cases h2 <;> simp [person, owns] at hp1 hp2 ho
  o_rights := fun _ hp => hp
  o_machine_owner := by
    intro m hm
    cases m
    · simp [machine] at hm
    · simp [machine] at hm
    · exact ⟨Ent.human, rfl, rfl⟩
  o_scope := by
    intro m r hm _
    cases m <;> cases r
    · simp [machine] at hm
    · simp [machine] at hm
    · exact ⟨Ent.human, rfl, rfl, rfl⟩
  o_machine_not_own_human := by
    intro m h hm hp ho
    cases m <;> cases h <;> simp [machine, person, owns] at hm hp ho
  o_delegated := by
    intro m r hd
    cases m <;> cases r
    · simp [delegated] at hd
    · simp [delegated] at hd
    · exact ⟨rfl, Ent.human, rfl, rfl, rfl, rfl⟩

/-- Earlier name of `bookModel` (when the domain had two elements), kept so that existing
review scripts still elaborate. -/
abbrev twoModel := bookModel

/-- Consistency witness: the whole axiom set is inhabited by a finite structure. -/
theorem book_axioms_consistent : Nonempty (BookAxioms Ent Res Time Act) := ⟨bookModel⟩

-- Non-vacuity: the model is not the empty-relation model. Each relation the axioms
-- constrain has at least one true instance, so the axioms are exercised, not satisfied by
-- emptiness.
theorem nonvacuous_owns : bookModel.Owns Ent.human Ent.machine := rfl
theorem nonvacuous_person : bookModel.Person Ent.human := rfl
theorem nonvacuous_machine : bookModel.Machine Ent.machine := rfl
theorem nonvacuous_delegation : bookModel.DelegatedProperty Ent.machine Res.file := rfl
theorem nonvacuous_act : bookModel.Does Ent.human Act.write := rfl
theorem nonvacuous_answerable : bookModel.Ans Ent.human Act.write Time.last := rfl
/-- Non-vacuity of `o_no_human_owns_human`: its premise holds for a pair of distinct persons
in the model, and the conclusion is checked for that pair (and the reverse pair). -/
theorem two_distinct_persons_exist :
    ∃ a b : Ent, bookModel.Person a ∧ bookModel.Person b ∧ a ≠ b :=
  ⟨Ent.human, Ent.human2, rfl, rfl, by decide⟩

theorem no_human_owns_human_exercised :
    bookModel.Person Ent.human ∧ bookModel.Person Ent.human2 ∧ Ent.human ≠ Ent.human2 ∧
      ¬ bookModel.Owns Ent.human Ent.human2 ∧ ¬ bookModel.Owns Ent.human2 Ent.human := by
  refine ⟨rfl, rfl, by decide, ?_, ?_⟩ <;> simp [bookModel, owns]

theorem final_not_trivial : ¬ bookModel.Final Time.now := by
  simp [bookModel, final]

/-- With A0, "no human owns another human" is derivable (and holds even for h1 = h2). -/
theorem no_human_owns_human_from_a0 {E R T X : Type} (M : BookAxioms E R T X)
    (h1 h2 : E) (hp : M.Person h2) : ¬ M.Owns h1 h2 :=
  M.a0_exclusive h1 h2 hp (M.a0_owned_by_god h2 hp)

/-- The A0-free core: the ownership ontology without A0, A1 or A2. -/
structure CoreAxioms (E R : Type) where
  Person : E → Prop
  Machine : E → Prop
  Owns : E → E → Prop
  OwnsRes : E → R → Prop
  HasPropertyRights : E → Prop
  MachineScope : E → R → Prop
  ExplicitDelegation : E → E → R → Prop
  DelegatedProperty : E → R → Prop
  o_disjoint : ∀ e, Person e → Machine e → False
  o_no_human_owns_human : ∀ h1 h2, Person h1 → Person h2 → h1 ≠ h2 → ¬ Owns h1 h2
  o_rights : ∀ h, Person h → HasPropertyRights h
  o_machine_owner : ∀ m, Machine m → ∃ h, Person h ∧ Owns h m
  o_scope : ∀ m r, Machine m → MachineScope m r → ∃ h, Person h ∧ Owns h m ∧ OwnsRes h r
  o_machine_not_own_human : ∀ m h, Machine m → Person h → ¬ Owns m h
  o_delegated : ∀ m r, DelegatedProperty m r →
    Machine m ∧ ∃ h, Person h ∧ Owns h m ∧ OwnsRes h r ∧ ExplicitDelegation h m r

/-- Every model of the book's axioms is a model of the core (the core is weaker). -/
def toCore {E R T X : Type} (M : BookAxioms E R T X) : CoreAxioms E R where
  Person := M.Person
  Machine := M.Machine
  Owns := M.Owns
  OwnsRes := M.OwnsRes
  HasPropertyRights := M.HasPropertyRights
  MachineScope := M.MachineScope
  ExplicitDelegation := M.ExplicitDelegation
  DelegatedProperty := M.DelegatedProperty
  o_disjoint := M.o_disjoint
  o_no_human_owns_human := M.o_no_human_owns_human
  o_rights := M.o_rights
  o_machine_owner := M.o_machine_owner
  o_scope := M.o_scope
  o_machine_not_own_human := M.o_machine_not_own_human
  o_delegated := M.o_delegated

/-- The core holds in the same finite model, read without any theological predicate. -/
def coreModel : CoreAxioms Ent Res := toCore bookModel

theorem core_consistent_without_a0 : Nonempty (CoreAxioms Ent Res) := ⟨coreModel⟩

/-- What is proved, exactly: in the core model, reading `OwnedByGod` as the empty predicate
violates A0's `a0_owned_by_god` (some person is not "owned by God" under that reading). So
this core model does not force A0. It is nearly trivial, because the core has no God symbol
at all; it is NOT a general independence proof, and it says nothing about other readings. -/
theorem core_model_does_not_force_a0 :
    ¬ (∀ h : Ent, coreModel.Person h → (fun _ : Ent => False) h) := by
  intro hall
  exact hall Ent.human rfl

end FreedomKernel.A0FiniteModel
