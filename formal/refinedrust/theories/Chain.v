(* RefinedRust track (status/REFINEDRUST_DAG.md): the functional specification of tcb::dag::validate_chain as
   executable Rocq definitions. The crypto boundary is NOT axiomatised: the four Oracle functions (content hash,
   root-signature check, delegated-signature check, pk hash) are SECTION VARIABLES, so every definition and lemma
   below is universally quantified over them (the same "every behaviour of the oracle" reading as the Verus and
   Aeneas proofs). No unproved goal and no axiom-like command is allowed in this directory (CI gate: check-proofs.sh). *)
From Stdlib Require Import ZArith List Bool.
Import ListNotations.
Open Scope Z_scope.

(* The fields of authgate_kernel::tcb::types::CapabilityProof that validate_chain reads. Byte arrays are lists of
   bytes; `cp_parent = None` is IssuerRef::Root, `Some h` is IssuerRef::Delegated { parent_hash = h }. *)
Record CP := mkCP {
  cp_proof_hash : list Z;
  cp_subject_id : list Z;
  cp_resource_hash : list Z;
  cp_rights : Z;
  cp_expiry : Z;
  cp_epoch : Z;
  cp_parent : option (list Z);
}.

Definition beq_bytes (a b : list Z) : bool := if list_eq_dec Z.eq_dec a b then true else false.

Section Chain.
  Variable content_hash : CP -> list Z.   (* dag::content_hash *)
  Variable root_sig_ok : CP -> bool.      (* dag::root_signature_ok under the caller's root key *)
  Variable deleg_sig_ok : CP -> bool.     (* dag::delegated_signature_check returns Ok *)
  Variable pk_hash : CP -> list Z.        (* dag::issuer_key_id *)

  Definition content_ok (p : CP) : bool := beq_bytes (content_hash p) (cp_proof_hash p).
  Definition is_candidate (h : list Z) (q : CP) : bool := beq_bytes (cp_proof_hash q) h && content_ok q.
  (* dag::find_parent: the FIRST bundle proof whose stored id is h and whose content hashes to it. *)
  Definition find_parent (all : list CP) (h : list Z) : option CP := find (is_candidate h) all.
  Definition rights_subset (c p : Z) : bool := Z.eqb (Z.land c (Z.lnot p)) 0.
  Definition right_delegate : Z := 4.     (* types.rs: RIGHT_DELEGATE = 0b100 *)
  Definition holds_delegate (r : Z) : bool := negb (Z.eqb (Z.land r right_delegate) 0).
  Definition fresh (m now : Z) (p : CP) : bool := (m <=? cp_epoch p) && (now <? cp_expiry p).
  Definition max_chain_depth : nat := 16.

  (* dag::check_node, verdict only: Some (inl tt) = Accept, Some (inr par) = continue at par, None = Err. *)
  Definition check_node (all : list CP) (m now : Z) (cur : CP) : option (unit + CP) :=
    if negb (fresh m now cur) then None else
    match cp_parent cur with
    | None => if root_sig_ok cur then Some (inl tt) else None
    | Some h =>
        if negb (deleg_sig_ok cur) then None else
        match find_parent all h with
        | None => None
        | Some par =>
            if beq_bytes (cp_resource_hash cur) (cp_resource_hash par)
               && beq_bytes (pk_hash cur) (cp_subject_id par)
               && rights_subset (cp_rights cur) (cp_rights par)
               && holds_delegate (cp_rights par)
            then Some (inr par) else None
        end
    end.

  (* Lean's `walk` (formal/lean4/FreedomKernel/Chain.lean) with the bundle lookup explicit; `fuel` nodes may be
     checked. validate_chain checks the leaf and at most MAX_CHAIN_DEPTH parents: 17 nodes. *)
  Fixpoint walk (fuel : nat) (all : list CP) (m now : Z) (cur : CP) : bool :=
    match fuel with
    | O => false
    | S f =>
        match check_node all m now cur with
        | None => false
        | Some (inl _) => true
        | Some (inr par) => walk f all m now par
        end
    end.

  (* THE SPECIFICATION: validate_chain(leaf, all, root_key, m, now) is Ok iff this is true. *)
  Definition validate_chain_spec (leaf : CP) (all : list CP) (m now : Z) : bool :=
    content_ok leaf && walk (S max_chain_depth) all m now leaf.
End Chain.

(* Non-vacuity on concrete oracles: both verdicts are reachable. D-03 (valid iff now < expiry): the leaf
   expires at 1000, so it is accepted at 999 and refused at 1000 (the boundary itself) and after. *)
Definition ex_leaf : CP := mkCP [1] [2] [3] 7 1000 1 None.
Example spec_accepts : validate_chain_spec cp_proof_hash (fun _ => true) (fun _ => true) (fun _ => [2]) ex_leaf [] 1 999 = true.
Proof. reflexivity. Qed.
Example spec_rejects_at_expiry : validate_chain_spec cp_proof_hash (fun _ => true) (fun _ => true) (fun _ => [2]) ex_leaf [] 1 1000 = false.
Proof. reflexivity. Qed.
Example spec_rejects_expired : validate_chain_spec cp_proof_hash (fun _ => true) (fun _ => true) (fun _ => [2]) ex_leaf [] 1 1001 = false.
Proof. reflexivity. Qed.
Example spec_rejects_relabelled_leaf : validate_chain_spec (fun _ => [9]) (fun _ => true) (fun _ => true) (fun _ => [2]) ex_leaf [] 1 999 = false.
Proof. reflexivity. Qed.
