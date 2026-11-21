(** HeapLang model of authgate-kernel dag.rs validate_chain WITH the bundle lookup and key identity.
    The parent of a node is found by identifier in an unordered bundle [all], like
    `all_proofs.iter().find(|p| p.proof_hash == parent_hash)`; cycles are therefore possible and are
    stopped only by the depth bound.
    Node = (id, (subject, (epoch, (rights, (resource, (is_root, (parent_id, (issuer_key, (sigtoken, hc))))))))).
    A parent is FOUND only if its stored id matches AND [hc] holds (its id equals the hash of its content):
    the dag.rs fix against relabelled / tampered / shadowing proofs.
    Signature check: [sig_ok key token] (Axioms.v) with key = [rk] (the root key argument) for root
    nodes and the node's own [issuer_key] for delegated ones, as in dag.rs.
    Issuer binding (AT-5.1): dag.rs checks SHA-256(issuer_pubkey) = parent.subject_id.  Here the hash
    is the PARAMETER [hv] (a HeapLang function value); theorems are stated for ANY hash function [H]
    realised by [hv] (hypothesis, not an axiom): no injectivity / collision resistance is assumed, and
    the result says exactly [H (issuer_key n) = subject p] on every hop. *)
From iris.heap_lang Require Import lang proofmode notation.
From SluiceIris Require Import Axioms model.

Definition b_id : val := λ: "n", Fst "n".
Definition b_subj : val := λ: "n", Fst (Snd "n").
Definition b_epoch : val := λ: "n", Fst (Snd (Snd "n")).
Definition b_rights : val := λ: "n", Fst (Snd (Snd (Snd "n"))).
Definition b_res : val := λ: "n", Fst (Snd (Snd (Snd (Snd "n")))).
Definition b_root : val := λ: "n", Fst (Snd (Snd (Snd (Snd (Snd "n"))))).
Definition b_parent : val := λ: "n", Fst (Snd (Snd (Snd (Snd (Snd (Snd "n")))))).
Definition b_ikey : val := λ: "n", Fst (Snd (Snd (Snd (Snd (Snd (Snd (Snd "n"))))))).
Definition b_sig : val := λ: "n", Fst (Snd (Snd (Snd (Snd (Snd (Snd (Snd (Snd "n")))))))).
(** [hc]: the node's stored id equals the hash of its content (dag.rs [content_hash_matches]). *)
Definition b_hc : val := λ: "n", Snd (Snd (Snd (Snd (Snd (Snd (Snd (Snd (Snd "n")))))))).

(** First node of the bundle with the given id (dag.rs `find`). *)
Definition find_id : val :=
  rec: "f" "id" "l" :=
    match: "l" with
      NONE => NONE
    | SOME "c" =>
        if: (b_id (Fst "c") = "id") && b_hc (Fst "c") then SOME (Fst "c") else "f" "id" (Snd "c")
    end.

(** verify_b all rk m d n: same check order as dag.rs. *)
Definition verify_b : val :=
  rec: "walk" "all" "rk" "hv" "m" "d" "n" :=
    if: #MAX_DEPTH < "d" then #false
    else if: b_epoch "n" < "m" then #false
    else if: ~ (sig_ok (if: b_root "n" then "rk" else b_ikey "n") (b_sig "n")) then #false
    else if: b_root "n" then #true
    else match: find_id (b_parent "n") "all" with
      NONE => #false
    | SOME "p" =>
        if: b_res "n" ≠ b_res "p" then #false
        else if: "hv" (b_ikey "n") ≠ b_subj "p" then #false
        else if: (BinOp AndOp (b_rights "n") (~ (b_rights "p"))) ≠ #0 then #false
        else "walk" "all" "rk" "hv" "m" ("d" + #1) "p"
    end.
