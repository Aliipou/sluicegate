(** Evidence file: every headline result must depend ONLY on the sig_ok oracle.
    scripts/check-assumptions.sh builds this and fails if any other axiom appears
    or if a Print Assumptions output is missing. *)
From SluiceIris Require Import Axioms Oracle_consistent model spec model_bundle spec_bundle.
(* list model *)
Print Assumptions no_excess_subset.
Print Assumptions walk_b_sound.
Print Assumptions verify_spec.
Print Assumptions verify_sound.
Print Assumptions walk_b_accepts_example.
(* bundle model (parent found by id; cycles possible) *)
Print Assumptions walk_h_sound.
Print Assumptions acc_endpoint.
Print Assumptions find_spec.
Print Assumptions verify_b_spec.
Print Assumptions verify_b_sound.
Print Assumptions walk_h_accepts_scrambled.
Print Assumptions walk_h_rejects_cycle.
Print Assumptions walk_h_rejects_wrong_issuer.
Print Assumptions walk_h_rejects_untrusted_root.
(* u64 correspondence of the attenuation test *)
Print Assumptions no_excess_u64.
(* consistency of the sig_ok specification: proven for concrete oracles, no Axioms.v dependency *)
Print Assumptions sig_ok_true_spec.
Print Assumptions sig_ok_false_spec.
Print Assumptions find_node_ok.
Print Assumptions walk_h_rejects_relabelled_parent.
Print Assumptions walk_h_forged_duplicate_does_not_shadow.
