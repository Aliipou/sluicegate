(** Specification of [verify] (mirrors formal/lean4 Chain.lean walk).
    Part 1: [verify_spec]   - the HeapLang code returns exactly [walk_b] (functional correctness).
    Part 2: [walk_b_sound]  - a pure lemma: when [walk_b] is true, a root is reached through
                              nodes that all satisfy epoch/signature/resource checks and the
                              leaf's rights are a subset of every node's rights on the path.
    Both are modulo the [sig_ok] oracle (Axioms.v). NOT modelled: bindsParent (hash binding),
    64-bit width of rights (rights are unbounded Z here). *)
From iris.heap_lang Require Import lang proofmode notation primitive_laws.
From stdpp Require Import list.
From SluiceIris Require Import Axioms model.

Record node := Node {
  n_ep : Z; n_rt : Z; n_rs : Z; n_isroot : bool; n_tok : val }.

Definition node_val (n : node) : val :=
  (#(n_ep n), (#(n_rt n), (#(n_rs n), (#(n_isroot n), n_tok n))))%V.

Fixpoint chain_val (l : list node) : val :=
  match l with
  | [] => NONEV
  | n :: r => SOMEV (node_val n, chain_val r)
  end.

(** Executable mirror of the HeapLang code (same check order). *)
Fixpoint walk_b (m d : Z) (l : list node) : bool :=
  match l with
  | [] => false
  | n :: rest =>
    if bool_decide (MAX_DEPTH < d)%Z then false
    else if bool_decide (n_ep n < m)%Z then false
    else if negb (sig_ok_pred (n_tok n)) then false
    else if n_isroot n then true
    else match rest with
      | [] => false
      | p :: _ =>
        if negb (bool_decide (n_rs n = n_rs p)) then false
        else if negb (bool_decide (Z.land (n_rt n) (n_rt p) = n_rt n)) then false
        else walk_b m (d + 1) rest
    end
  end.

Lemma bd_Z (a b : Z) : bool_decide ((#a)%V = (#b)%V) = bool_decide (a = b).
Proof.
  apply bool_decide_ext. split; [intros H; by simplify_eq|intros ->; done].
Qed.

Section spec.
Context `{!heapGS_gen hlc Σ}.

Lemma verify_spec (m d : Z) (l : list node) :
  {{{ True }}} verify #m #d (chain_val l) {{{ RET #(walk_b m d l); True }}}.
Proof.
  iIntros (Φ) "_ HΦ".
  iInduction l as [|n rest] "IH" forall (d Φ).
  - rewrite /verify. wp_pures. by iApply "HΦ".
  - destruct n as [ep rt rs ir tok].
    rewrite /verify /node_val /n_epoch /n_rights /n_res /n_root /n_sig /=.
    wp_pures.
    case_bool_decide as Hd; wp_pures.
    { by iApply "HΦ". }
    case_bool_decide as He; wp_pures.
    { by iApply "HΦ". }
    wp_apply sig_ok_spec; [done|]. iIntros "_".
    destruct (sig_ok_pred tok) eqn:Hs; wp_pures; simpl.
    2:{ by iApply "HΦ". }
    destruct ir; wp_pures.
    { by iApply "HΦ". }
    destruct rest as [|p rest'].
    { wp_pures. by iApply "HΦ". }
    destruct p as [ep' rt' rs' ir' tok'].
    rewrite /node_val /=. wp_pures.
    rewrite bd_Z.
    destruct (bool_decide (rs = rs')) eqn:Hr; wp_pures; simpl.
    2:{ by iApply "HΦ". }
    rewrite bd_Z.
    destruct (bool_decide (Z.land rt rt' = rt)) eqn:Ha.
    2:{ wp_pures. simpl. by iApply "HΦ". }
    wp_pure (If _ _ _).
    wp_pure (BinOp PlusOp _ _).
    simpl.
    iApply ("IH" $! ((d + 1)%Z) Φ with "[HΦ]").
    iNext. iExact "HΦ".
Qed.

End spec.

(** ---- Part 2: soundness of the pure walk (no Iris, no HeapLang) ---- *)

(** Rights attenuation c <= p, as bits (Lean NoExcess: c &&& ~~~p = 0). *)
Definition subset_bits (c p : Z) : Prop :=
  forall i, 0 <= i -> Z.testbit c i = true -> Z.testbit p i = true.

Lemma subset_refl c : subset_bits c c.
Proof. intros i _ H; exact H. Qed.

Lemma subset_trans a b c : subset_bits a b -> subset_bits b c -> subset_bits a c.
Proof. intros H1 H2 i Hi Ha. apply H2; [done|]. by apply H1. Qed.

Lemma land_subset c p : Z.land c p = c -> subset_bits c p.
Proof.
  intros H i Hi Hc.
  pose proof (f_equal (fun z => Z.testbit z i) H) as E. simpl in E.
  rewrite Z.land_spec Hc /= in E.
  by rewrite -E.
Qed.

(** If [walk_b] accepts a chain starting at [n], there is a root node [r] at index [k] such that
    every node [x] on the path up to [r]: has epoch >= m, passed the signature oracle, is for the
    same resource as the leaf [n], and has rights that are a superset of the leaf's rights. *)
Lemma walk_b_sound m (rest : list node) : forall (n : node) (d : Z),
  walk_b m d (n :: rest) = true ->
  exists (k : nat) (r : node), (n :: rest) !! k = Some r /\ n_isroot r = true /\
    (d + Z.of_nat k <= MAX_DEPTH)%Z /\
    forall (i : nat) (x : node), (i <= k)%nat -> (n :: rest) !! i = Some x ->
      (m <= n_ep x)%Z /\ sig_ok_pred (n_tok x) = true /\ n_rs x = n_rs n /\
      subset_bits (n_rt n) (n_rt x).
Proof.
  induction rest as [|p rest IH]; intros n d H; simpl in H.
  - case_bool_decide as E1; [done|].
    case_bool_decide as E2; [done|].
    destruct (sig_ok_pred (n_tok n)) eqn:Hs; [|done]. simpl in H.
    destruct (n_isroot n) eqn:Hr; [|done].
    exists 0%nat, n.
    refine (conj _ (conj _ (conj _ _))); [done|done|simpl; lia|].
    intros i1 x Hi Hx. assert (i1 = 0)%nat as -> by lia. simpl in Hx. injection Hx as <-.
    refine (conj _ (conj _ (conj _ _))); [lia|done|done|apply subset_refl].
  - case_bool_decide as E1; [done|].
    case_bool_decide as E2; [done|].
    destruct (sig_ok_pred (n_tok n)) eqn:Hs; [|done]. simpl in H.
    destruct (n_isroot n) eqn:Hr.
    + exists 0%nat, n.
      refine (conj _ (conj _ (conj _ _))); [done|done|simpl; lia|].
      intros i1 x Hi Hx. assert (i1 = 0)%nat as -> by lia. simpl in Hx. injection Hx as <-.
      refine (conj _ (conj _ (conj _ _))); [lia|done|done|apply subset_refl].
    + destruct (bool_decide (n_rs n = n_rs p)) eqn:Hrs; [|done]; simpl in H.
      destruct (bool_decide (Z.land (n_rt n) (n_rt p) = n_rt n)) eqn:Ha; [|done]; simpl in H.
      apply bool_decide_eq_true_1 in Hrs. apply bool_decide_eq_true_1 in Ha.
      destruct (IH p (d + 1)%Z H) as (k & r & Hk & Hroot & Hd & Hall).
      exists (S k), r.
      refine (conj _ (conj _ (conj _ _))); [simpl; exact Hk|exact Hroot|rewrite Nat2Z.inj_succ; lia|].
      intros i1 x Hi Hx. destruct i1 as [|j].
      * simpl in Hx. injection Hx as <-.
        refine (conj _ (conj _ (conj _ _))); [lia|done|done|apply subset_refl].
      * simpl in Hx.
        destruct (Hall j x ltac:(lia) Hx) as (H1 & H2 & H3 & H4).
        refine (conj _ (conj _ (conj _ _))); [exact H1|exact H2|by rewrite H3|].
        eapply subset_trans; [apply land_subset, Ha|exact H4].
Qed.

(** The accepted-chain property, named. *)
Definition path_ok (m d : Z) (n : node) (rest : list node) : Prop :=
  exists (k : nat) (r : node), (n :: rest) !! k = Some r /\ n_isroot r = true /\
    (d + Z.of_nat k <= MAX_DEPTH)%Z /\
    forall (i : nat) (x : node), (i <= k)%nat -> (n :: rest) !! i = Some x ->
      (m <= n_ep x)%Z /\ sig_ok_pred (n_tok x) = true /\ n_rs x = n_rs n /\
      subset_bits (n_rt n) (n_rt x).

Section end_to_end.
Context `{!heapGS_gen hlc Σ}.

(** END-TO-END (modulo the [sig_ok] oracle): if the HeapLang [verify] accepts a chain started at
    depth 0, then it contains a root at some index k <= 16 such that every node up to it has
    epoch >= m, passed the signature oracle, is for the leaf's resource, and has rights that are a
    superset of the leaf's rights (no escalation).  bindsParent is NOT part of the model. *)
Theorem verify_sound (m : Z) (n : node) (rest : list node) :
  {{{ True }}} verify #m #0 (chain_val (n :: rest))
  {{{ (b : bool), RET #b; ⌜b = true -> path_ok m 0 n rest⌝ }}}.
Proof.
  iIntros (Φ) "_ HΦ".
  wp_apply (verify_spec m 0 (n :: rest) with "[//]").
  iIntros "_". iApply "HΦ". iPureIntro. intros H. exact (walk_b_sound m rest n 0 H).
Qed.

End end_to_end.

(** Non-vacuity: under the oracle accepting [tok], a 2-node chain (leaf rights 3, root rights 7,
    same resource, epochs >= 0) IS accepted by [walk_b], and an escalating chain is rejected. *)
Example walk_b_accepts_example (tok : val) : sig_ok_pred tok = true ->
  walk_b 0 0 [Node 0 3 5 false tok; Node 0 7 5 true tok] = true.
Proof. intros H. simpl. rewrite H. reflexivity. Qed.

Example walk_b_rejects_escalation (tok : val) : sig_ok_pred tok = true ->
  walk_b 0 0 [Node 0 7 5 false tok; Node 0 3 5 true tok] = false.
Proof. intros H. simpl. rewrite H. reflexivity. Qed.
