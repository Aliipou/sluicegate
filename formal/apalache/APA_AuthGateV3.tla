------------------------------ MODULE APA_AuthGateV3 ------------------------------
(*
  Apalache (symbolic) model of AuthGateV3 + MC_AuthGateV3 (formal/AuthGateV3.tla,
  formal/MC_AuthGateV3.tla), for `apalache-mc check`.

  Same instance, same transitions, same invariants as the TLC run. The changes
  are only those Apalache's type system and SMT encoding need, each listed here
  so a reviewer can check them against the TLC spec line by line:

   A1. Type annotations (@type / @typeAlias). TLC ignores them.
   A2. The MC constants (Actors, ProofHashes, Hash, MaxChainDepth, ...) are
       operator definitions with the MC values, not CONSTANTS + .cfg.
   A3. IssuerRef was a union of two record types ([type:{"Root"}] and
       [type:{"Delegated"}, parent_hash]); Apalache records in one set need one
       type, so every proof carries `issuer_type` and `parent_hash` ("" for Root).
   A4. ValidChain's RECURSIVE WalkChain is a fold over depths 0..MaxChainDepth+1
       (Apalache has no recursive operators). Each fold step is one WalkChain
       call: depth limit, then epoch, then the Root / Delegated case, in the same
       order. FindParent's CHOOSE is a fold that picks the bundle proof with the
       parent's hash (proof hashes are unique within every MC bundle, so the
       choice is the same proof CHOOSE returns).
   A5. IdentityBinding / Attenuation add `HasParent` before using FindParent: TLC
       would raise an error on a CHOOSE with no witness (the run fails); here the
       missing parent is a violation instead. Strictly stronger, never weaker.
   A6. audit_log is a SET of entries, not a Seq. Every invariant quantifies
       over all entries (\A i \in 1..Len) and CompositionMono is a union, so
       order and multiplicity are irrelevant to all of them. This removes TLC's
       Len(audit_log) <= 1 state constraint: logs of any length are covered.
   A7. TypeInvariant ranges are the finite MC ranges (Nat -> 0..MaxEpoch) so the
       same predicate can seed the inductive check.

  Checks (scripts/apalache/run.sh):
   * bounded:   init = Init, inv = Safety, --length=N (TLC: depth 9 with a
                one-entry log; here every trace of N steps, any log size).
   * inductive: IndInv is inductive (Init => IndInv; IndInv /\ Next => IndInv')
                and IndInv => Safety: Safety holds in EVERY reachable state,
                for traces of any length (unbounded, for this finite instance).
*)
EXTENDS Integers, FiniteSets, Apalache

\* @typeAlias: cap = { proof_hash: Str, subject_id: Str, resource_hash: Str,
\*   rights: Set(Str), expiry: Int, epoch: Int, issuer_type: Str,
\*   parent_hash: Str, issuer_pubkey: Str, sig_valid: Bool };
\* @typeAlias: action = { actor_id: Str, resource_hash: Str,
\*   required_rights: Set(Str), min_epoch: Int, timestamp: Int,
\*   cap_bundle: Set($cap), binding_valid: Bool };
\* @typeAlias: entry = { action: $action, decision: Str, revoked_at: Set(Str) };
\* @typeAlias: walk = { cur: $cap, status: Str };
APA_AuthGateV3_aliases == TRUE

\* ── A2: the MC instance ─────────────────────────────────────────────────────
Actors        == {"a0", "a1", "a2", "a3"}
Resources     == {"r1"}
ProofHashes   == {"h1", "h2", "h3", "h4", "h5"}
PublicKeys    == {"pk0", "pk1", "pk2", "pk3"}
RootKey       == "pk0"
MaxChainDepth == 2
MaxEpoch      == 2
AllRights     == {"READ", "WRITE", "DELEGATE", "EXECUTE",
                  "SPAWN", "NETWORK", "MODEL_INVOKE", "POLICY_MODIFY"}
Decision      == {"Permit", "Deny"}

\* @type: (Str) => Str;
Hash(k) ==
  CASE k = "pk0" -> "a0"
    [] k = "pk1" -> "a1"
    [] k = "pk2" -> "a2"
    [] OTHER     -> "a3"

\* @type: (Str, Str, Int, Str, Str, Str, Bool) => $cap;
Cap(ph, subj, ep, itype, parent, pk, sig) ==
  [ proof_hash |-> ph, subject_id |-> subj, resource_hash |-> "r1",
    rights |-> {"READ"}, expiry |-> 2, epoch |-> ep, issuer_type |-> itype,
    parent_hash |-> parent, issuer_pubkey |-> pk, sig_valid |-> sig ]

RootCap              == Cap("h1", "a1", 1, "Root",      "",   "pk0", TRUE)
DelegCap             == Cap("h2", "a2", 1, "Delegated", "h1", "pk1", TRUE)
StaleCap             == Cap("h3", "a1", 0, "Root",      "",   "pk0", TRUE)
BadSigCap            == Cap("h4", "a1", 1, "Root",      "",   "pk0", FALSE)
ImpersonationCap     == Cap("h5", "a2", 1, "Delegated", "h1", "pk3", TRUE)
StaleIntermediateCap == Cap("h5", "a2", 0, "Delegated", "h1", "pk1", TRUE)

\* @type: (Str, Set(Str), Int, Set($cap), Bool) => $action;
Act(actor, req, mep, bundle, bind) ==
  [ actor_id |-> actor, resource_hash |-> "r1", required_rights |-> req,
    min_epoch |-> mep, timestamp |-> 1, cap_bundle |-> bundle, binding_valid |-> bind ]

MCActions == {
  Act("a1", {"READ"},  1, {RootCap}, TRUE),                         \* ValidAction
  Act("a2", {"READ"},  1, {DelegCap, RootCap}, TRUE),               \* DelegatedAction
  Act("a1", {"READ"},  2, {StaleCap}, TRUE),                        \* StaleEpochAction
  Act("a1", {"READ"},  1, {BadSigCap}, TRUE),                       \* BadSigAction
  Act("a2", {"READ"},  1, {ImpersonationCap, RootCap}, TRUE),       \* ImpersonationAction
  Act("a3", {"READ"},  1, {RootCap}, TRUE),                         \* WrongActorAction
  Act("a1", {"READ"},  1, {RootCap}, FALSE),                        \* TamperedAction
  Act("a1", {"WRITE"}, 1, {RootCap}, TRUE),                         \* EscalationAction
  Act("a2", {"READ"},  1, {StaleIntermediateCap, RootCap}, TRUE)    \* StaleIntermediateAction
}

\* ── Chain validation (AuthGateV3 ValidChain; A4) ────────────────────────────
\* @type: ($cap, Set($cap)) => Bool;
HasParent(proof, bundle) ==
  /\ proof.issuer_type = "Delegated"
  /\ \E p \in bundle : p.proof_hash = proof.parent_hash

\* @type: ($cap, Set($cap)) => $cap;
FindParent(proof, bundle) ==
  LET \* @type: ($cap, $cap) => $cap;
      Pick(acc, p) == IF p.proof_hash = proof.parent_hash THEN p ELSE acc
  IN ApaFoldSet(Pick, proof, bundle)

\* @type: ($cap, Set($cap), Int) => Bool;
ValidChain(leaf, bundle, mep) ==
  LET \* @type: ($walk, Int) => $walk;
      Step(st, depth) ==
        IF st.status /= "walk" THEN st
        ELSE IF depth > MaxChainDepth THEN [cur |-> st.cur, status |-> "fail"]
        ELSE IF st.cur.epoch < mep THEN [cur |-> st.cur, status |-> "fail"]
        ELSE IF st.cur.issuer_type = "Root"
             THEN [cur |-> st.cur, status |-> IF st.cur.sig_valid THEN "ok" ELSE "fail"]
        ELSE IF ~(st.cur.sig_valid /\ HasParent(st.cur, bundle))
             THEN [cur |-> st.cur, status |-> "fail"]
        ELSE LET parent == FindParent(st.cur, bundle) IN
             IF /\ Hash(st.cur.issuer_pubkey) = parent.subject_id
                /\ st.cur.rights \subseteq parent.rights
             THEN [cur |-> parent, status |-> "walk"]
             ELSE [cur |-> st.cur, status |-> "fail"]
      Depths == MkSeq(MaxChainDepth + 2, LAMBDA i: i - 1)   \* <<0, ..., MaxChainDepth+1>>
  IN ApaFoldSeqLeft(Step, [cur |-> leaf, status |-> "walk"], Depths).status = "ok"

\* @type: ($action, Set(Str), Int) => Str;
Verify(action, revoked_set_var, now) ==
  IF ~action.binding_valid THEN "Deny"
  ELSE
    LET actor_caps == {c \in action.cap_bundle : c.subject_id = action.actor_id}
        valid_caps == {c \in actor_caps :
          /\ c.resource_hash = action.resource_hash
          /\ c.expiry >= now
          /\ c.epoch >= action.min_epoch
          /\ ValidChain(c, action.cap_bundle, action.min_epoch)
          /\ action.required_rights \subseteq c.rights
          /\ c.proof_hash \notin revoked_set_var}
    IN IF valid_caps = {} THEN "Deny" ELSE "Permit"

\* ── State ────────────────────────────────────────────────────────────────────
VARIABLES
  \* @type: Int;
  global_epoch,
  \* @type: Set(Str);
  revoked_set,
  \* @type: Str -> Set(Str);
  session_rights,
  \* @type: Set($entry);
  audit_log

vars == <<global_epoch, revoked_set, session_rights, audit_log>>

Init ==
  /\ global_epoch = 0
  /\ revoked_set = {}
  /\ session_rights = [a \in Actors |-> {}]
  /\ audit_log = {}

AdvanceEpoch(new_epoch) ==
  /\ new_epoch > global_epoch
  /\ new_epoch <= MaxEpoch
  /\ global_epoch' = new_epoch
  /\ UNCHANGED <<revoked_set, session_rights, audit_log>>

Revoke(h) ==
  /\ revoked_set' = revoked_set \union {h}
  /\ UNCHANGED <<global_epoch, session_rights, audit_log>>

ExecuteVerify(action, now) ==
  /\ action.min_epoch = global_epoch
  /\ LET d == Verify(action, revoked_set, now) IN
     /\ audit_log' = audit_log \union
                       {[action |-> action, decision |-> d, revoked_at |-> revoked_set]}
     /\ session_rights' =
          IF d = "Permit"
          THEN [session_rights EXCEPT ![action.actor_id] =
                  session_rights[action.actor_id] \union action.required_rights]
          ELSE session_rights
  /\ UNCHANGED <<global_epoch, revoked_set>>

Next ==
  \/ \E e \in 0..MaxEpoch : AdvanceEpoch(e)
  \/ \E h \in ProofHashes : Revoke(h)
  \/ \E a \in MCActions : \E t \in 0..MaxEpoch : ExecuteVerify(a, t)

\* ── Invariants (AuthGateV3, over a set-valued log; A5, A6, A7) ─────────────
Entries == [action : MCActions, decision : Decision, revoked_at : SUBSET ProofHashes]

TypeInvariant ==
  /\ global_epoch \in 0..MaxEpoch
  /\ revoked_set \subseteq ProofHashes
  /\ session_rights \in [Actors -> SUBSET AllRights]
  /\ audit_log \subseteq Entries

\* @type: ($entry) => Bool;
IsPermit(e) == e.decision = "Permit"

EpochSafety ==
  \A e \in audit_log : IsPermit(e) =>
    \A c \in e.action.cap_bundle :
      c.subject_id = e.action.actor_id => c.epoch >= e.action.min_epoch

IdentityBinding ==
  \A e \in audit_log : IsPermit(e) =>
    \A c \in e.action.cap_bundle : c.issuer_type = "Delegated" =>
      /\ HasParent(c, e.action.cap_bundle)
      /\ Hash(c.issuer_pubkey) = FindParent(c, e.action.cap_bundle).subject_id

Attenuation ==
  \A e \in audit_log : IsPermit(e) =>
    \A c \in e.action.cap_bundle : c.issuer_type = "Delegated" =>
      /\ HasParent(c, e.action.cap_bundle)
      /\ c.rights \subseteq FindParent(c, e.action.cap_bundle).rights

RevocationSafety ==
  \A e \in audit_log : IsPermit(e) =>
    \A c \in e.action.cap_bundle :
      c.subject_id = e.action.actor_id => c.proof_hash \notin e.revoked_at

CompositionMono ==
  \A actor \in Actors :
    session_rights[actor] =
      UNION { e.action.required_rights :
                e \in { f \in audit_log : IsPermit(f) /\ f.action.actor_id = actor } }

ResourceBinding ==
  \A e \in audit_log : IsPermit(e) =>
    \A c \in e.action.cap_bundle :
      c.subject_id = e.action.actor_id => c.resource_hash = e.action.resource_hash

ChainEpoch ==
  \A e \in audit_log : IsPermit(e) =>
    \A c \in e.action.cap_bundle :
      ValidChain(c, e.action.cap_bundle, e.action.min_epoch)

ChainComplete ==
  \A e \in audit_log : IsPermit(e) =>
    \A c \in e.action.cap_bundle :
      c.issuer_type = "Delegated" => HasParent(c, e.action.cap_bundle)

PermitSoundness ==
  \A e \in audit_log : IsPermit(e) =>
    \E c \in e.action.cap_bundle :
      /\ c.subject_id = e.action.actor_id
      /\ c.resource_hash = e.action.resource_hash
      /\ c.epoch >= e.action.min_epoch
      /\ ValidChain(c, e.action.cap_bundle, e.action.min_epoch)
      /\ e.action.required_rights \subseteq c.rights
      /\ c.proof_hash \notin e.revoked_at

BigSafety ==
  /\ TypeInvariant
  /\ EpochSafety
  /\ IdentityBinding
  /\ Attenuation
  /\ RevocationSafety
  /\ CompositionMono
  /\ ResourceBinding
  /\ ChainEpoch
  /\ ChainComplete

\* The ten invariants of MC_AuthGateV3.cfg.
Safety == BigSafety /\ PermitSoundness

\* Inductive strengthening. Safety is already inductive for this model: every
\* invariant is a per-entry fact that the step creating the entry establishes,
\* and AdvanceEpoch / Revoke do not touch existing entries (revoked_at is a
\* snapshot). The type part bounds every variable so the inductive check can
\* start from an ARBITRARY state satisfying IndInv.
TypeOK ==
  /\ global_epoch \in 0..MaxEpoch
  /\ revoked_set \in SUBSET ProofHashes
  /\ session_rights \in [Actors -> SUBSET AllRights]
  /\ audit_log \in SUBSET Entries

IndInv == TypeOK /\ Safety

\* Non-vacuity witnesses: each must be VIOLATED (a Permit is reachable, also via
\* a 2-node chain, and a revocation is reachable), checked by run.sh.
NoPermit == \A e \in audit_log : ~IsPermit(e)
NoDelegatedPermit == \A e \in audit_log : IsPermit(e) => e.action.actor_id /= "a2"
NoRevokedDeny ==
  \A e \in audit_log : ~(e.decision = "Deny" /\ e.revoked_at /= {} /\ e.action.actor_id = "a1"
                          /\ e.action.binding_valid /\ e.action.required_rights = {"READ"}
                          /\ e.action.min_epoch = 1 /\ "h1" \in e.revoked_at)
=============================================================================
