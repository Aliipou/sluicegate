# Mutants for the A0 finite model

`run-a0-mutants.sh` checks `../FreedomKernel/A0FiniteModel.lean` (must pass), then makes six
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

A surviving mutant means the consistency witness does not actually exercise that axiom.

Run: `LEAN=lean PYTHON=python3 bash formal/lean4/mutants/run-a0-mutants.sh` (exit 0 = original
checks and all six mutants are killed). Not wired into CI on this branch (there is no Lean job
here yet); run by hand.

Last run (2026-12-15, Lean 4.37.0, Windows): original checks, 6 of 6 killed.
