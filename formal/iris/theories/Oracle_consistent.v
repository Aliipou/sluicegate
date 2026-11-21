(** Consistency of the [sig_ok] specification (Axioms.v): the same statement, with the Parameters
    replaced by concrete definitions, is PROVEN.  Hence the three Axioms.v declarations are jointly
    satisfiable and cannot make the other theorems vacuous.  This file does NOT import Axioms.v, so it
    adds no assumptions; check_assumptions.v shows both lemmas closed under the global context.
    Limits: a satisfying instance is a constant oracle; this shows consistency, not that Ed25519
    implements the specification (that is the external trust assumption). *)
From iris.heap_lang Require Import lang proofmode notation primitive_laws.

Definition sig_ok_true : val := λ: "k" "t", #true.
Definition sig_ok_false : val := λ: "k" "t", #false.

Section consistent.
Context `{!heapGS_gen hlc Σ}.

Lemma sig_ok_true_spec (k t : val) :
  {{{ True }}} sig_ok_true k t {{{ RET #((fun (_ _ : val) => true) k t); True }}}.
Proof.
  iIntros (Φ) "_ HΦ". rewrite /sig_ok_true. wp_pures. by iApply "HΦ".
Qed.

Lemma sig_ok_false_spec (k t : val) :
  {{{ True }}} sig_ok_false k t {{{ RET #((fun (_ _ : val) => false) k t); True }}}.
Proof.
  iIntros (Φ) "_ HΦ". rewrite /sig_ok_false. wp_pures. by iApply "HΦ".
Qed.

End consistent.
