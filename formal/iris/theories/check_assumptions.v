(** Evidence file: every headline result must depend ONLY on the sig_ok oracle.
    scripts/check-assumptions.sh builds this and fails if any other axiom appears
    or if a Print Assumptions output is missing. *)
From SluiceIris Require Import Axioms model spec.
Print Assumptions no_excess_subset.
Print Assumptions walk_b_sound.
Print Assumptions verify_spec.
Print Assumptions verify_sound.
Print Assumptions walk_b_accepts_example.
