(** HeapLang model of authgate-kernel dag.rs validate_chain WITH the bundle lookup.
    Unlike model.v (where the list IS the walk), the parent of a node is found by identifier in an
    unordered bundle [all], exactly like `all_proofs.iter().find(|p| p.proof_hash == parent_hash)`.
    Cycles are therefore possible and are stopped only by the depth bound.
    Node = (id, (epoch, (rights, (resource, (is_root, (parent_id, (binds_parent, sigtoken))))))).
    Hashes are modelled as integers (dag.rs: 32-byte arrays; only equality is used).
    The signature check is the oracle [sig_ok] (Axioms.v); SHA-256 binding is the Bool [binds_parent]. *)
From iris.heap_lang Require Import lang proofmode notation.
From SluiceIris Require Import Axioms model.

Definition b_id : val := λ: "n", Fst "n".
Definition b_epoch : val := λ: "n", Fst (Snd "n").
Definition b_rights : val := λ: "n", Fst (Snd (Snd "n")).
Definition b_res : val := λ: "n", Fst (Snd (Snd (Snd "n"))).
Definition b_root : val := λ: "n", Fst (Snd (Snd (Snd (Snd "n")))).
Definition b_parent : val := λ: "n", Fst (Snd (Snd (Snd (Snd (Snd "n"))))).
Definition b_bind : val := λ: "n", Fst (Snd (Snd (Snd (Snd (Snd (Snd "n")))))).
Definition b_sig : val := λ: "n", Snd (Snd (Snd (Snd (Snd (Snd (Snd "n")))))).

(** First node of the bundle with the given id (dag.rs `find`). *)
Definition find_id : val :=
  rec: "f" "id" "l" :=
    match: "l" with
      NONE => NONE
    | SOME "c" =>
        if: b_id (Fst "c") = "id" then SOME (Fst "c") else "f" "id" (Snd "c")
    end.

(** verify_b all m d n: same check order as dag.rs / model.v, parent found by [find_id]. *)
Definition verify_b : val :=
  rec: "walk" "all" "m" "d" "n" :=
    if: #MAX_DEPTH < "d" then #false
    else if: b_epoch "n" < "m" then #false
    else if: ~ (sig_ok (b_sig "n")) then #false
    else if: b_root "n" then #true
    else match: find_id (b_parent "n") "all" with
      NONE => #false
    | SOME "p" =>
        if: b_res "n" ≠ b_res "p" then #false
        else if: ~ (b_bind "n") then #false
        else if: (BinOp AndOp (b_rights "n") (~ (b_rights "p"))) ≠ #0 then #false
        else "walk" "all" "m" ("d" + #1) "p"
    end.
