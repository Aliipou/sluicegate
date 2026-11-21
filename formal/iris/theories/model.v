(** HeapLang model of authgate-kernel dag.rs validate_chain (leaf first).
    Node = (epoch, (rights, (resource, (is_root, (binds_parent, sigtoken))))).
    Chain = list value: NONEV | SOMEV (node, rest).
    The signature check is the abstract oracle [sig_ok key token] (Axioms.v) with the constant key #0 (keys are not
    modelled in this list model; see model_bundle.v for root_key/issuer_key); the SHA-256 issuer binding
    (AT-5.1) is the Bool field [binds_parent], the same abstraction as Lean Chain.lean [bindsParent]. *)
From iris.heap_lang Require Import lang proofmode notation.
From SluiceIris Require Import Axioms.

Definition MAX_DEPTH : Z := 16.

Definition n_epoch : val := λ: "n", Fst "n".
Definition n_rights : val := λ: "n", Fst (Snd "n").
Definition n_res : val := λ: "n", Fst (Snd (Snd "n")).
Definition n_root : val := λ: "n", Fst (Snd (Snd (Snd "n"))).
Definition n_bind : val := λ: "n", Fst (Snd (Snd (Snd (Snd "n")))).
Definition n_sig : val := λ: "n", Snd (Snd (Snd (Snd (Snd "n")))).

(** verify m d chain: order of checks exactly as in Lean [walk] (and dag.rs):
    depth, epoch, signature, root, resource, binding, attenuation, recurse.
    Attenuation is the literal Rust test [(child & !parent) == 0]; [~] on an integer is Z.lnot. *)
Definition verify : val :=
  rec: "walk" "m" "d" "l" :=
    match: "l" with
      NONE => #false
    | SOME "cell" =>
        let: "n" := Fst "cell" in
        let: "rest" := Snd "cell" in
        if: #MAX_DEPTH < "d" then #false
        else if: n_epoch "n" < "m" then #false
        else if: ~ (sig_ok #0 (n_sig "n")) then #false
        else if: n_root "n" then #true
        else match: "rest" with
          NONE => #false
        | SOME "pc" =>
            let: "p" := Fst "pc" in
            if: n_res "n" ≠ n_res "p" then #false
            else if: ~ (n_bind "n") then #false
            else if: (BinOp AndOp (n_rights "n") (~ (n_rights "p"))) ≠ #0 then #false
            else "walk" "m" ("d" + #1) "rest"
        end
    end.
