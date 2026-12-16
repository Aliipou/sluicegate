# Mutants for the A0 finite model

`run-a0-mutants.sh` checks `../FreedomKernel/A0FiniteModel.lean` (must pass), then makes seven
copies, each with one interpretation changed so that exactly one axiom group is false in the
two-element model, and requires every copy to FAIL to check:

| mutant | change | axiom it breaks |
|---|---|---|
| m1_machine_owns_human | machine owns the human | A0 exclusivity, ontology "machines do not own humans" |
| m2_ownerless_machine | human no longer owns the machine | ontology "every machine has a human owner" (and scope, delegation) |
| m3_ultimate_authority | `UltAuth` true everywhere | A1 Tawhid |
| m4_no_final_time | no time is final | A2 Ma'ad (a final time exists) |
| m5_human_machine_overlap | the human is also a machine | ontology "persons and machines are disjoint" |
| m6_human_owns_human | the human owns itself | A0 exclusivity |
| m7_human_owns_other_human | the first human owns the second | A0 exclusivity, ontology "no human owns another human" (non-vacuous: the model has two persons) |

A surviving mutant means the consistency witness does not actually exercise that axiom.

Run: `LEAN=lean PYTHON=python3 bash formal/lean4/mutants/run-a0-mutants.sh` (exit 0 = original
checks and all seven mutants are killed). Not wired into CI on this branch (there is no Lean job
here yet); run by hand.

Last run (2026-12-16, Lean 4.37.0, Windows): original checks, 7 of 7 killed.

`review_a0_vacuity.ps1` (reviewer's script, untracked) still fails, by construction of its
witness: it claims `Ent.machine` is a person. The model's own non-vacuity witness is
`two_distinct_persons_exist` (`Ent.human`, `Ent.human2`).
