---- MODULE MC_AuthGateV3_TTrace_1798243211 ----
EXTENDS Sequences, TLCExt, Toolbox, Naturals, TLC, MC_AuthGateV3

_expression ==
    LET MC_AuthGateV3_TEExpression == INSTANCE MC_AuthGateV3_TEExpression
    IN MC_AuthGateV3_TEExpression!expression
----

_trace ==
    LET MC_AuthGateV3_TETrace == INSTANCE MC_AuthGateV3_TETrace
    IN MC_AuthGateV3_TETrace!trace
----

_inv ==
    ~(
        TLCGet("level") = Len(_TETrace)
        /\
        revoked_set = ({})
        /\
        audit_log = (<<[action |-> [resource_hash |-> "r1", actor_id |-> "a1", required_rights |-> {"READ"}, claimed_epoch |-> 0, timestamp |-> 1, cap_bundle |-> {[proof_hash |-> "h3", subject_id |-> "a1", resource_hash |-> "r1", rights |-> {"READ"}, expiry |-> 2, epoch |-> 0, issuer |-> [type |-> "Root"], issuer_pubkey |-> "pk0", sig_valid |-> TRUE]}, binding_valid |-> TRUE], decision |-> "Permit", revoked_at |-> {}, epoch_at |-> 1]>>)
        /\
        session_rights = ([a0 |-> {}, a1 |-> {"READ"}, a2 |-> {}, a3 |-> {}])
        /\
        global_epoch = (1)
    )
----

_init ==
    /\ session_rights = _TETrace[1].session_rights
    /\ revoked_set = _TETrace[1].revoked_set
    /\ global_epoch = _TETrace[1].global_epoch
    /\ audit_log = _TETrace[1].audit_log
----

_next ==
    /\ \E i,j \in DOMAIN _TETrace:
        /\ \/ /\ j = i + 1
              /\ i = TLCGet("level")
        /\ session_rights  = _TETrace[i].session_rights
        /\ session_rights' = _TETrace[j].session_rights
        /\ revoked_set  = _TETrace[i].revoked_set
        /\ revoked_set' = _TETrace[j].revoked_set
        /\ global_epoch  = _TETrace[i].global_epoch
        /\ global_epoch' = _TETrace[j].global_epoch
        /\ audit_log  = _TETrace[i].audit_log
        /\ audit_log' = _TETrace[j].audit_log

\* Uncomment the ASSUME below to write the states of the error trace
\* to the given file in Json format. Note that you can pass any tuple
\* to `JsonSerialize`. For example, a sub-sequence of _TETrace.
    \* ASSUME
    \*     LET J == INSTANCE Json
    \*         IN J!JsonSerialize("MC_AuthGateV3_TTrace_1798243211.json", _TETrace)

=============================================================================

 Note that you can extract this module `MC_AuthGateV3_TEExpression`
  to a dedicated file to reuse `expression` (the module in the 
  dedicated `MC_AuthGateV3_TEExpression.tla` file takes precedence 
  over the module `MC_AuthGateV3_TEExpression` below).

---- MODULE MC_AuthGateV3_TEExpression ----
EXTENDS Sequences, TLCExt, Toolbox, Naturals, TLC, MC_AuthGateV3

expression == 
    [
        \* To hide variables of the `MC_AuthGateV3` spec from the error trace,
        \* remove the variables below.  The trace will be written in the order
        \* of the fields of this record.
        session_rights |-> session_rights
        ,revoked_set |-> revoked_set
        ,global_epoch |-> global_epoch
        ,audit_log |-> audit_log
        
        \* Put additional constant-, state-, and action-level expressions here:
        \* ,_stateNumber |-> _TEPosition
        \* ,_session_rightsUnchanged |-> session_rights = session_rights'
        
        \* Format the `session_rights` variable as Json value.
        \* ,_session_rightsJson |->
        \*     LET J == INSTANCE Json
        \*     IN J!ToJson(session_rights)
        
        \* Lastly, you may build expressions over arbitrary sets of states by
        \* leveraging the _TETrace operator.  For example, this is how to
        \* count the number of times a spec variable changed up to the current
        \* state in the trace.
        \* ,_session_rightsModCount |->
        \*     LET F[s \in DOMAIN _TETrace] ==
        \*         IF s = 1 THEN 0
        \*         ELSE IF _TETrace[s].session_rights # _TETrace[s-1].session_rights
        \*             THEN 1 + F[s-1] ELSE F[s-1]
        \*     IN F[_TEPosition - 1]
    ]

=============================================================================



Parsing and semantic processing can take forever if the trace below is long.
 In this case, it is advised to uncomment the module below to deserialize the
 trace from a generated binary file.

\*
\*---- MODULE MC_AuthGateV3_TETrace ----
\*EXTENDS IOUtils, TLC, MC_AuthGateV3
\*
\*trace == IODeserialize("MC_AuthGateV3_TTrace_1798243211.bin", TRUE)
\*
\*=============================================================================
\*

---- MODULE MC_AuthGateV3_TETrace ----
EXTENDS TLC, MC_AuthGateV3

trace == 
    <<
    ([revoked_set |-> {},audit_log |-> <<>>,session_rights |-> [a0 |-> {}, a1 |-> {}, a2 |-> {}, a3 |-> {}],global_epoch |-> 0]),
    ([revoked_set |-> {},audit_log |-> <<>>,session_rights |-> [a0 |-> {}, a1 |-> {}, a2 |-> {}, a3 |-> {}],global_epoch |-> 1]),
    ([revoked_set |-> {},audit_log |-> <<[action |-> [resource_hash |-> "r1", actor_id |-> "a1", required_rights |-> {"READ"}, claimed_epoch |-> 0, timestamp |-> 1, cap_bundle |-> {[proof_hash |-> "h3", subject_id |-> "a1", resource_hash |-> "r1", rights |-> {"READ"}, expiry |-> 2, epoch |-> 0, issuer |-> [type |-> "Root"], issuer_pubkey |-> "pk0", sig_valid |-> TRUE]}, binding_valid |-> TRUE], decision |-> "Permit", revoked_at |-> {}, epoch_at |-> 1]>>,session_rights |-> [a0 |-> {}, a1 |-> {"READ"}, a2 |-> {}, a3 |-> {}],global_epoch |-> 1])
    >>
----


=============================================================================

---- CONFIG MC_AuthGateV3_TTrace_1798243211 ----
CONSTANTS
    Actors <- MCActors
    Resources <- MCResources
    ProofHashes <- MCProofHashes
    PublicKeys <- MCPublicKeys
    RootKey <- MCRootKey
    MaxChainDepth <- MCMaxChainDepth
    MaxEpoch <- MCMaxEpoch
    Hash <- MCHash
    AdapterChoosesEpoch = TRUE

INVARIANT
    _inv

CHECK_DEADLOCK
    \* CHECK_DEADLOCK off because of PROPERTY or INVARIANT above.
    FALSE

INIT
    _init

NEXT
    _next

CONSTANT
    _TETrace <- _trace

ALIAS
    _expression
=============================================================================
\* Generated on Sat Dec 26 02:00:12 EET 2026