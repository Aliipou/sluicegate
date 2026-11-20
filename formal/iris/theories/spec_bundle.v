(** Specification and proofs for the bundle-lookup model (model_bundle.v).
    Part A (pure):  [find_node], [walk_h] (fuel = remaining depth), inductive [acc] (a valid delegation
                    path through the bundle), [walk_h_sound].
    Part B (Iris):  [find_spec], [verify_b_spec] (code = walk_h), end-to-end [verify_b_sound].
    Modulo ONLY the sig_ok oracle (Axioms.v).  Cycles in the bundle are handled: the walk is bounded by
    the depth limit, and soundness is about the path it actually followed. *)
From iris.heap_lang Require Import lang proofmode notation primitive_laws.
From stdpp Require Import list.
From SluiceIris Require Import Axioms model model_bundle spec.

(* ------------------------------------------------------------------ *)
(** * Part A: pure model *)

Record bnode := BNode {
  bn_id : Z; bn_ep : Z; bn_rt : Z; bn_rs : Z; bn_isroot : bool; bn_par : Z; bn_bi : bool; bn_tok : val }.

Definition bnode_val (n : bnode) : val :=
  (#(bn_id n), (#(bn_ep n), (#(bn_rt n), (#(bn_rs n), (#(bn_isroot n),
    (#(bn_par n), (#(bn_bi n), bn_tok n)))))))%V.

Fixpoint bundle_val (l : list bnode) : val :=
  match l with
  | [] => NONEV
  | n :: r => SOMEV (bnode_val n, bundle_val r)
  end.

(** dag.rs [all_proofs.iter().find(..)]: first node with the id. *)
Fixpoint find_node (id : Z) (l : list bnode) : option bnode :=
  match l with
  | [] => None
  | n :: r => if bool_decide (bn_id n = id) then Some n else find_node id r
  end.

Definition opt_val (o : option bnode) : val :=
  match o with None => NONEV | Some n => SOMEV (bnode_val n) end.

(** [walk_h f] = the walk with [f] = (MAX_DEPTH + 1 - depth) steps left; f = 0 is the depth-exceeded case. *)
Fixpoint walk_h (f : nat) (m : Z) (all : list bnode) (n : bnode) : bool :=
  match f with
  | O => false
  | S f' =>
    if bool_decide (bn_ep n < m)%Z then false
    else if negb (sig_ok_pred (bn_tok n)) then false
    else if bn_isroot n then true
    else match find_node (bn_par n) all with
      | None => false
      | Some p =>
        if negb (bool_decide (bn_rs n = bn_rs p)) then false
        else if negb (bn_bi n) then false
        else if negb (no_excess (bn_rt n) (bn_rt p)) then false
        else walk_h f' m all p
    end
  end.

(** [acc m all k n r]: a delegation path of [k] hops from [n] to the root [r], where every parent was
    found in the bundle, every node on it (including the root) has epoch >= m and passed the signature
    oracle, every hop keeps the resource, has its binding flag set and does not escalate rights. *)
Inductive acc (m : Z) (all : list bnode) : nat -> bnode -> bnode -> Prop :=
  | acc_root n :
      (m <= bn_ep n)%Z -> sig_ok_pred (bn_tok n) = true -> bn_isroot n = true -> acc m all 0 n n
  | acc_step n p r k :
      (m <= bn_ep n)%Z -> sig_ok_pred (bn_tok n) = true -> bn_isroot n = false ->
      find_node (bn_par n) all = Some p -> bn_rs n = bn_rs p -> bn_bi n = true ->
      subset_bits (bn_rt n) (bn_rt p) -> acc m all k p r -> acc m all (S k) n r.

Lemma find_node_in id l p : find_node id l = Some p -> p ∈ l.
Proof.
  induction l as [|n l IH]; simpl; [done|].
  case_bool_decide as Hid.
  - intros [= <-]. left.
  - intros Hf. right. by apply IH.
Qed.

Lemma walk_h_sound f m all n : walk_h f m all n = true -> exists k r, (k < f)%nat /\ acc m all k n r.
Proof.
  revert n. induction f as [|f IH]; intros n Hw; simpl in Hw; [done|].
  case_bool_decide as E1; [done|].
  destruct (sig_ok_pred (bn_tok n)) eqn:Hs; [|done]. simpl in Hw.
  destruct (bn_isroot n) eqn:Hr.
  - exists 0%nat, n. split; [lia|]. apply acc_root; [lia|done|done].
  - destruct (find_node (bn_par n) all) as [p|] eqn:Hf; [|done].
    destruct (bool_decide (bn_rs n = bn_rs p)) eqn:Hrs; [|done]; simpl in Hw.
    destruct (bn_bi n) eqn:Hb; [|done]; simpl in Hw.
    destruct (no_excess (bn_rt n) (bn_rt p)) eqn:Ha; [|done]; simpl in Hw.
    apply bool_decide_eq_true_1 in Hrs. apply bool_decide_eq_true_1, no_excess_subset in Ha.
    destruct (IH p Hw) as (k & r & Hk & Hacc).
    exists (S k), r. split; [lia|].
    eapply acc_step; [lia|done|done|exact Hf|exact Hrs|exact Hb|exact Ha|exact Hacc].
Qed.

(** What an accepted path gives at its endpoints. *)
Lemma acc_endpoint m all k n r : acc m all k n r ->
  bn_isroot r = true /\ (m <= bn_ep r)%Z /\ bn_rs n = bn_rs r /\
  subset_bits (bn_rt n) (bn_rt r) /\ (k = 0%nat /\ r = n \/ (0 < k)%nat /\ r ∈ all).
Proof.
  induction 1 as [n H1 H2 H3|n p r k H1 H2 H3 H4 H5 H6 H7 H8 IH].
  - refine (conj H3 (conj H1 (conj eq_refl (conj (subset_refl _) _)))). left. done.
  - destruct IH as (Hr & Hm & Hrs & Hsub & Hin).
    refine (conj Hr (conj Hm (conj (eq_trans H5 Hrs) (conj (subset_trans _ _ _ H7 Hsub) _)))).
    right. split; [lia|].
    destruct Hin as [(-> & ->)|(_ & Hin)]; [by eapply find_node_in|exact Hin].
Qed.

(* ------------------------------------------------------------------ *)
(** * Part B: Iris *)

Lemma to_nat_nonpos (z : Z) : (z <= 0)%Z -> Z.to_nat z = 0%nat.
Proof. destruct z; [done|lia|done]. Qed.

Section iris.
Context `{!heapGS_gen hlc Σ}.

Lemma find_spec (id : Z) (l : list bnode) :
  {{{ True }}} find_id #id (bundle_val l) {{{ RET (opt_val (find_node id l)); True }}}.
Proof.
  iIntros (Φ) "_ HΦ".
  iInduction l as [|n rest] "IH" forall (Φ).
  - rewrite /find_id. wp_pures. by iApply "HΦ".
  - destruct n as [i ep rt rs ir par bi tok].
    rewrite /find_id /b_id /=. wp_pures.
    rewrite bd_Z. simpl.
    case_bool_decide as Hi.
    + wp_pures. by iApply "HΦ".
    + wp_pure (If _ _ _). wp_pure (Snd _).
      iApply ("IH" $! Φ with "[HΦ]"). iNext. iExact "HΦ".
Qed.

Lemma verify_b_spec (f : nat) (all : list bnode) (m d : Z) (n : bnode) :
  f = Z.to_nat (17 - d) ->
  {{{ True }}} verify_b (bundle_val all) #m #d (bnode_val n) {{{ RET #(walk_h f m all n); True }}}.
Proof.
  iIntros (Hf Φ) "_ HΦ".
  iInduction f as [|f'] "IH" forall (d n Hf Φ).
  - rewrite /verify_b. wp_pures.
    case_bool_decide as Hd; wp_pures.
    + by iApply "HΦ".
    + exfalso. assert (Hd' : (d <= 16)%Z) by (unfold MAX_DEPTH in Hd; lia). lia.
  - destruct n as [i ep rt rs ir par bi tok].
    rewrite /verify_b /bnode_val /b_epoch /b_sig /b_root /b_parent /b_res /b_bind /b_rights /=.
    wp_pures.
    destruct (bool_decide (MAX_DEPTH < d)%Z) eqn:Hd0; wp_pures.
    { exfalso. apply bool_decide_eq_true_1 in Hd0. assert (Hd' : (16 < d)%Z) by exact Hd0.
      pose proof (to_nat_nonpos (17 - d) ltac:(lia)) as Hz. rewrite Hz in Hf. done. }
    destruct (bool_decide (ep < m)%Z) eqn:He0; wp_pures.
    { by iApply "HΦ". }
    wp_apply sig_ok_spec; [done|]. iIntros "_".
    destruct (sig_ok_pred tok) eqn:Hs; wp_pures; simpl.
    2:{ by iApply "HΦ". }
    destruct ir; wp_pures.
    { by iApply "HΦ". }
    wp_apply (find_spec with "[//]"). iIntros "_".
    destruct (find_node par all) as [p|] eqn:Hfn; simpl.
    2:{ wp_pures. by iApply "HΦ". }
    destruct p as [i' ep' rt' rs' ir' par' bi' tok']. rewrite /bnode_val /=.
    wp_pures.
    rewrite bd_Z.
    destruct (bool_decide (rs = rs')) eqn:Hr; wp_pures; simpl.
    2:{ by iApply "HΦ". }
    destruct bi; wp_pures; simpl.
    2:{ by iApply "HΦ". }
    rewrite bd_Z.
    destruct (bool_decide (Z.land rt (Z.lnot rt') = 0%Z)) eqn:Ha.
    2:{ wp_pures. simpl. rewrite /no_excess Ha. by iApply "HΦ". }
    wp_pure (If _ _ _).
    wp_pure (BinOp PlusOp _ _).
    simpl. rewrite /no_excess Ha /=.
    assert (Hd16 : (d <= 16)%Z).
    { apply bool_decide_eq_false_1 in Hd0. unfold MAX_DEPTH in Hd0. lia. }
    assert (Hfuel : f' = Z.to_nat (17 - (d + 1))).
    { assert (E1 : Z.of_nat (S f') = (17 - d)%Z) by (rewrite Hf; apply Z2Nat.id; lia).
      assert (E2 : (17 - (d + 1))%Z = Z.of_nat f') by lia.
      rewrite E2 Nat2Z.id. done. }
    iApply ("IH" $! ((d + 1)%Z) (BNode i' ep' rt' rs' ir' par' bi' tok') Hfuel Φ with "[HΦ]").
    iNext. iExact "HΦ".
Qed.

(** END-TO-END (modulo the [sig_ok] oracle): if the HeapLang [verify_b] accepts [n] against bundle [all]
    (depth 0), there is a delegation path of k <= 16 hops through the bundle from [n] to a root,
    and at its endpoints: the root is a root, has epoch >= m, the leaf's resource, and rights covering
    the leaf's; a non-trivial path ends at a node that is IN the bundle. *)
Theorem verify_b_sound (all : list bnode) (m : Z) (n : bnode) :
  {{{ True }}} verify_b (bundle_val all) #m #0 (bnode_val n)
  {{{ (b : bool), RET #b; ⌜b = true -> exists (k : nat) (r : bnode), (k <= 16)%nat /\ acc m all k n r /\
        bn_isroot r = true /\ (m <= bn_ep r)%Z /\ bn_rs n = bn_rs r /\ subset_bits (bn_rt n) (bn_rt r) /\
        (k = 0%nat /\ r = n \/ (0 < k)%nat /\ r ∈ all)⌝ }}}.
Proof.
  iIntros (Φ) "_ HΦ".
  wp_apply (verify_b_spec 17%nat all m 0 n with "[//]"); [done|].
  iIntros "_". iApply "HΦ". iPureIntro. intros H.
  destruct (walk_h_sound _ _ _ _ H) as (k & r & Hk & Hacc).
  exists k, r. refine (conj _ (conj Hacc _)); [lia|].
  exact (acc_endpoint _ _ _ _ _ Hacc).
Qed.

End iris.

(* ------------------------------------------------------------------ *)
(** * Non-vacuity and cycle behaviour *)

Definition tk (t : val) (i ep rt rs : Z) (ir : bool) (par : Z) (bi : bool) : bnode :=
  BNode i ep rt rs ir par bi t.

(** Accepts a 3-node chain whose bundle order is scrambled (parents found by id, not position). *)
Example walk_h_accepts_scrambled (t : val) : sig_ok_pred t = true ->
  let leaf := tk t 3 0 1 9 false 2 true in
  let mid  := tk t 2 0 3 9 false 1 true in
  let root := tk t 1 0 7 9 true 0 false in
  walk_h 17 0 [root; leaf; mid] leaf = true.
Proof. intros H. vm_compute. rewrite H. reflexivity. Qed.

(** A 2-cycle (a's parent is b, b's parent is a, neither root) is rejected: only the depth bound stops it. *)
Example walk_h_rejects_cycle (t : val) : sig_ok_pred t = true ->
  let a := tk t 1 0 1 9 false 2 true in
  let b := tk t 2 0 1 9 false 1 true in
  walk_h 17 0 [a; b] a = false.
Proof. intros H. vm_compute. rewrite H. reflexivity. Qed.

(** Missing parent is rejected. *)
Example walk_h_rejects_missing_parent (t : val) : sig_ok_pred t = true ->
  let a := tk t 1 0 1 9 false 42 true in
  walk_h 17 0 [a] a = false.
Proof. intros H. vm_compute. rewrite H. reflexivity. Qed.

(** Escalation through the bundle is rejected. *)
Example walk_h_rejects_escalation (t : val) : sig_ok_pred t = true ->
  let leaf := tk t 1 0 7 9 false 2 true in
  let root := tk t 2 0 3 9 true 0 false in
  walk_h 17 0 [leaf; root] leaf = false.
Proof. intros H. vm_compute. rewrite H. reflexivity. Qed.
