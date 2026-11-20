(** The ONLY trusted assumptions of formal/iris: Ed25519 signature checking
    is an abstract oracle (same abstraction as [sigOk] in formal/lean4
    Chain.lean).  Nothing else may be assumed. *)
From iris.heap_lang Require Import lang proofmode notation.
From iris.base_logic.lib Require Import iprop.
From iris.heap_lang Require Import primitive_laws.

(** [sig_ok] is the HeapLang closure doing the check; [sig_ok_pred] is its
    abstract meaning on a signature token. *)
Parameter sig_ok_pred : val -> bool.
Parameter sig_ok : val.

Axiom sig_ok_spec : forall `{!heapGS_gen hlc Σ} (t : val),
  {{{ True }}} sig_ok t {{{ RET #(sig_ok_pred t); True }}}.
