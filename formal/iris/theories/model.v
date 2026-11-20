(** HeapLang model of authgate-kernel dag.rs validate_chain (leaf first).
    Node = (epoch, (rights, (resource, (is_root, sigtoken)))).
    Chain = list value: NONEV | SOMEV (node, rest). *)
From iris.heap_lang Require Import lang proofmode notation.
From SluiceIris Require Import Axioms.

Definition MAX_DEPTH : Z := 16.

Definition n_epoch : val := λ: "n", Fst "n".
Definition n_rights : val := λ: "n", Fst (Snd "n").
Definition n_res : val := λ: "n", Fst (Snd (Snd "n")).
Definition n_root : val := λ: "n", Fst (Snd (Snd (Snd "n"))).
Definition n_sig : val := λ: "n", Snd (Snd (Snd (Snd "n"))).

(** verify m d chain: order of checks as in Lean [walk]:
    depth, epoch, signature, root, resource, rights-subset, recurse. *)
Definition verify : val :=
  rec: "walk" "m" "d" "l" :=
    match: "l" with
      NONE => #false
    | SOME "cell" =>
        let: "n" := Fst "cell" in
        let: "rest" := Snd "cell" in
        if: #MAX_DEPTH < "d" then #false
        else if: n_epoch "n" < "m" then #false
        else if: ~ (sig_ok (n_sig "n")) then #false
        else if: n_root "n" then #true
        else match: "rest" with
          NONE => #false
        | SOME "pc" =>
            let: "p" := Fst "pc" in
            if: n_res "n" ≠ n_res "p" then #false
            else if: (BinOp AndOp (n_rights "n") (n_rights "p")) ≠ n_rights "n" then #false
            else "walk" "m" ("d" + #1) "rest"
        end
    end.
