(** Specification and proofs for the HeapLang [verify] of model.v.
    Part A (pure):  [walk_b], rights lemmas, [walk_b_sound].
    Part B (Iris):  [verify_spec] (code = walk_b) and the end-to-end [verify_sound].
    All results are modulo the single oracle in Axioms.v (sig_ok, sig_ok_pred, sig_ok_spec).
    Remaining modelling gaps are listed in status/I1.md (list-position parent lookup instead of
    hash lookup; SHA-256 binding abstracted to the Bool [n_bi]; no Ed25519 security). *)
From iris.heap_lang Require Import lang proofmode notation primitive_laws.
From stdpp Require Import list.
From SluiceIris Require Import Axioms model.

(* ------------------------------------------------------------------ *)
(** * Part A: pure model *)

(** The list model uses one constant key (keys are modelled in spec_bundle.v). *)
Abbreviation key0 := (#0)%V.

Record node := Node {
  n_ep : Z; n_rt : Z; n_rs : Z; n_isroot : bool; n_bi : bool; n_tok : val }.

Definition node_val (n : node) : val :=
  (#(n_ep n), (#(n_rt n), (#(n_rs n), (#(n_isroot n), (#(n_bi n), n_tok n)))))%V.

Fixpoint chain_val (l : list node) : val :=
  match l with
  | [] => NONEV
  | n :: r => SOMEV (node_val n, chain_val r)
  end.

(** Rust/Lean attenuation test: [(child & !parent) = 0]. *)
Definition no_excess (c p : Z) : bool := bool_decide (Z.land c (Z.lnot p) = 0%Z).

(** Executable mirror of the HeapLang code, same check order as model.v / Lean [walk]. *)
Fixpoint walk_b (m d : Z) (l : list node) : bool :=
  match l with
  | [] => false
  | n :: rest =>
    if bool_decide (MAX_DEPTH < d)%Z then false
    else if bool_decide (n_ep n < m)%Z then false
    else if negb (sig_ok_pred key0 (n_tok n)) then false
    else if n_isroot n then true
    else match rest with
      | [] => false
      | p :: _ =>
        if negb (bool_decide (n_rs n = n_rs p)) then false
        else if negb (n_bi n) then false
        else if negb (no_excess (n_rt n) (n_rt p)) then false
        else walk_b m (d + 1) rest
    end
  end.

(** Bitwise subset c <= p. *)
Definition subset_bits (c p : Z) : Prop :=
  forall i : Z, (0 <= i)%Z -> Z.testbit c i = true -> Z.testbit p i = true.

Lemma subset_refl c : subset_bits c c.
Proof. intros i _ H; exact H. Qed.

Lemma subset_trans a b c : subset_bits a b -> subset_bits b c -> subset_bits a c.
Proof. intros H1 H2 i Hi Ha. apply H2; [done|]. by apply H1. Qed.

(** The Rust/Lean test [c & !p = 0] is exactly bitwise subset (both directions), for ALL integers,
    in particular for u64 values. *)
Lemma no_excess_subset (c p : Z) : Z.land c (Z.lnot p) = 0%Z <-> subset_bits c p.
Proof.
  split.
  - intros H i Hi Hc.
    pose proof (proj2 (Z.bits_inj_iff' _ _) H i Hi) as E.
    rewrite Z.land_spec Z.lnot_spec // Z.testbit_0_l in E.
    rewrite Hc /= in E.
    destruct (Z.testbit p i); simpl in E; done.
  - intros H. apply Z.bits_inj'. intros i Hi.
    rewrite Z.land_spec Z.lnot_spec // Z.testbit_0_l.
    destruct (Z.testbit c i) eqn:Hc; [|done].
    rewrite (H i Hi Hc). done.
Qed.

(** u64 correspondence: Rust's `c & !p` on u64 is `c & (2^64 - 1 - p)`; for c, p < 2^64 it equals the
    unbounded Z test used above, so [no_excess_subset] is exactly the u64 attenuation check. *)
Lemma no_excess_u64 (c p : Z) : (0 <= c < 2^64)%Z -> (0 <= p < 2^64)%Z ->
  Z.land c (Z.lnot p) = Z.land c (2^64 - 1 - p)%Z.
Proof.
  intros Hc Hp.
  assert (E64 : (2^64 = 18446744073709551616)%Z) by reflexivity.
  assert (Hcm : Z.land c (Z.ones 64) = c).
  { rewrite Z.land_ones; [|lia]. apply Z.mod_small. lia. }
  assert (Hq : Z.land (Z.lnot p) (Z.ones 64) = (2^64 - 1 - p)%Z).
  { rewrite Z.land_ones; [|lia].
    symmetry. apply Z.mod_unique_pos with (q := (-1)%Z); [lia|]. unfold Z.lnot. lia. }
  rewrite <- Hq. rewrite <- Hcm at 1.
  rewrite -Z.land_assoc (Z.land_comm (Z.ones 64) (Z.lnot p)).
  reflexivity.
Qed.

(** If [walk_b] accepts a chain starting at [n] at depth [d], there is a root node [r] at index [k]
    with [d + k <= 16] such that every node [x] on the path up to [r]: has epoch >= m, passed the
    signature oracle, has the leaf's resource and rights covering the leaf's; and every node strictly
    before the root has its binding flag set. *)
Definition path_ok (m d : Z) (n : node) (rest : list node) : Prop :=
  exists (k : nat) (r : node), (n :: rest) !! k = Some r /\ n_isroot r = true /\
    (d + Z.of_nat k <= MAX_DEPTH)%Z /\
    (forall (i : nat) (x : node), (i <= k)%nat -> (n :: rest) !! i = Some x ->
      (m <= n_ep x)%Z /\ sig_ok_pred key0 (n_tok x) = true /\ n_rs x = n_rs n /\
      subset_bits (n_rt n) (n_rt x)) /\
    (forall (i : nat) (x : node), (i < k)%nat -> (n :: rest) !! i = Some x -> n_bi x = true).

Lemma walk_b_sound m (rest : list node) : forall (n : node) (d : Z),
  walk_b m d (n :: rest) = true -> path_ok m d n rest.
Proof.
  induction rest as [|p rest IH]; intros n d H; simpl in H.
  - case_bool_decide as E1; [done|].
    case_bool_decide as E2; [done|].
    destruct (sig_ok_pred key0 (n_tok n)) eqn:Hs; [|done]. simpl in H.
    destruct (n_isroot n) eqn:Hr; [|done].
    exists 0%nat, n.
    refine (conj _ (conj _ (conj _ (conj _ _)))); [done|done|simpl; lia| |intros i x Hi; lia].
    intros i1 x Hi Hx. assert (i1 = 0)%nat as -> by lia. simpl in Hx. injection Hx as <-.
    refine (conj _ (conj _ (conj _ _))); [lia|done|done|apply subset_refl].
  - case_bool_decide as E1; [done|].
    case_bool_decide as E2; [done|].
    destruct (sig_ok_pred key0 (n_tok n)) eqn:Hs; [|done]. simpl in H.
    destruct (n_isroot n) eqn:Hr.
    + exists 0%nat, n.
      refine (conj _ (conj _ (conj _ (conj _ _)))); [done|done|simpl; lia| |intros i x Hi; lia].
      intros i1 x Hi Hx. assert (i1 = 0)%nat as -> by lia. simpl in Hx. injection Hx as <-.
      refine (conj _ (conj _ (conj _ _))); [lia|done|done|apply subset_refl].
    + destruct (bool_decide (n_rs n = n_rs p)) eqn:Hrs; [|done]; simpl in H.
      destruct (n_bi n) eqn:Hb; [|done]; simpl in H.
      destruct (no_excess (n_rt n) (n_rt p)) eqn:Ha; [|done]; simpl in H.
      apply bool_decide_eq_true_1 in Hrs.
      apply bool_decide_eq_true_1, no_excess_subset in Ha.
      destruct (IH p (d + 1)%Z H) as (k & r & Hk & Hroot & Hd & Hall & Hbind).
      exists (S k), r.
      refine (conj _ (conj _ (conj _ (conj _ _))));
        [simpl; exact Hk|exact Hroot|rewrite Nat2Z.inj_succ; lia| |].
      * intros i1 x Hi Hx. destruct i1 as [|j].
        -- simpl in Hx. injection Hx as <-.
           refine (conj _ (conj _ (conj _ _))); [lia|done|done|apply subset_refl].
        -- simpl in Hx.
           destruct (Hall j x ltac:(lia) Hx) as (H1 & H2 & H3 & H4).
           refine (conj _ (conj _ (conj _ _))); [exact H1|exact H2|by rewrite H3|].
           eapply subset_trans; [exact Ha|exact H4].
      * intros i1 x Hi Hx. destruct i1 as [|j].
        -- simpl in Hx. injection Hx as <-. exact Hb.
        -- simpl in Hx. exact (Hbind j x ltac:(lia) Hx).
Qed.

(* ------------------------------------------------------------------ *)
(** * Part B: Iris *)

Lemma bd_Z (a b : Z) : bool_decide ((#a)%V = (#b)%V) = bool_decide (a = b).
Proof.
  apply bool_decide_ext. split; [intros H; by simplify_eq|intros ->; done].
Qed.

Section iris.
Context `{!heapGS_gen hlc Σ}.

(** The HeapLang code returns exactly [walk_b]. *)
Lemma verify_spec (m d : Z) (l : list node) :
  {{{ True }}} verify #m #d (chain_val l) {{{ RET #(walk_b m d l); True }}}.
Proof.
  iIntros (Φ) "_ HΦ".
  iInduction l as [|n rest] "IH" forall (d Φ).
  - rewrite /verify. wp_pures. by iApply "HΦ".
  - destruct n as [ep rt rs ir bi tok].
    rewrite /verify /node_val /n_epoch /n_rights /n_res /n_root /n_bind /n_sig /=.
    wp_pures.
    case_bool_decide as Hd; wp_pures.
    { by iApply "HΦ". }
    case_bool_decide as He; wp_pures.
    { by iApply "HΦ". }
    wp_apply sig_ok_spec; [done|]. iIntros "_".
    destruct (sig_ok_pred key0 tok) eqn:Hs; wp_pures; simpl.
    2:{ by iApply "HΦ". }
    destruct ir; wp_pures.
    { by iApply "HΦ". }
    destruct rest as [|p rest'].
    { wp_pures. by iApply "HΦ". }
    destruct p as [ep' rt' rs' ir' bi' tok'].
    rewrite /node_val /=. wp_pures.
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
    iApply ("IH" $! ((d + 1)%Z) Φ with "[HΦ]").
    iNext. iExact "HΦ".
Qed.

(** END-TO-END (modulo the [sig_ok] oracle): if the HeapLang [verify] accepts a chain from depth 0,
    the chain has a root at some index k <= 16 and the [path_ok] conditions hold. *)
Theorem verify_sound (m : Z) (n : node) (rest : list node) :
  {{{ True }}} verify #m #0 (chain_val (n :: rest))
  {{{ (b : bool), RET #b; ⌜b = true -> path_ok m 0 n rest⌝ }}}.
Proof.
  iIntros (Φ) "_ HΦ".
  wp_apply (verify_spec m 0 (n :: rest) with "[//]").
  iIntros "_". iApply "HΦ". iPureIntro. intros H. exact (walk_b_sound m rest n 0 H).
Qed.

End iris.

(* ------------------------------------------------------------------ *)
(** * Non-vacuity: the property is satisfiable, and each check can reject *)

Example walk_b_accepts_example (tok : val) : sig_ok_pred key0 tok = true ->
  walk_b 0 0 [Node 0 3 5 false true tok; Node 0 7 5 true false tok] = true.
Proof. intros H. vm_compute. rewrite H. reflexivity. Qed.

Example walk_b_rejects_escalation (tok : val) : sig_ok_pred key0 tok = true ->
  walk_b 0 0 [Node 0 7 5 false true tok; Node 0 3 5 true false tok] = false.
Proof. intros H. vm_compute. rewrite H. reflexivity. Qed.

Example walk_b_rejects_unbound (tok : val) : sig_ok_pred key0 tok = true ->
  walk_b 0 0 [Node 0 3 5 false false tok; Node 0 7 5 true false tok] = false.
Proof. intros H. vm_compute. rewrite H. reflexivity. Qed.

Example walk_b_rejects_resource_mismatch (tok : val) : sig_ok_pred key0 tok = true ->
  walk_b 0 0 [Node 0 3 5 false true tok; Node 0 7 6 true false tok] = false.
Proof. intros H. vm_compute. rewrite H. reflexivity. Qed.
