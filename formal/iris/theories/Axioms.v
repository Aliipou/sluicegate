(** The ONLY trusted assumptions of formal/iris: Ed25519 signature checking is an abstract oracle.
    [sig_ok key token] is the HeapLang closure doing the check of [token] under public key [key];
    [sig_ok_pred key token] is its abstract meaning (a deterministic total function of both).
    Nothing else may be assumed.  Oracle_consistent.v proves this specification is satisfiable
    (so the axiom cannot make the development vacuous by being inconsistent). *)
From iris.heap_lang Require Import lang proofmode notation.
From iris.base_logic.lib Require Import iprop.
From iris.heap_lang Require Import primitive_laws.

Parameter sig_ok_pred : val -> val -> bool.
Parameter sig_ok : val.

Axiom sig_ok_spec : forall `{!heapGS_gen hlc Σ} (k t : val),
  {{{ True }}} sig_ok k t {{{ RET #(sig_ok_pred k t); True }}}.
