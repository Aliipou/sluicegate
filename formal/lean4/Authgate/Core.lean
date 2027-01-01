-- Core.lean — Fundamental types for authgate-kernel formal model.
-- This file defines the mathematical objects; Invariants.lean states properties
-- over them; Proofs.lean proves those properties.

import Mathlib.Data.Finset.Basic
import Mathlib.Data.List.Basic

namespace Authgate

-- Rights bitmask. We model it as a Finset of right names for clarity.
-- The implementation uses u64 bitmasks; the correspondence is established
-- by the Rights.toFinset bijection (not proved here, assumed by construction).
abbrev RightName := String
abbrev Rights := Finset RightName

-- A principal's identity (hash of their key material in the implementation).
abbrev PrincipalId := Nat

-- A resource's identity (hash of canonical resource descriptor).
abbrev ResourceId := Nat

-- Epoch number. Increases monotonically; never wraps.
abbrev Epoch := Nat

-- Unix timestamp in seconds.
abbrev Timestamp := Nat

-- Cryptographic validity of a proof node. We treat signature verification
-- as an oracle (IsValidSig) — its soundness is assumed from the ed25519
-- security proof, not reproved here.
opaque IsValidSig : PrincipalId → List Nat → List Nat → Prop

-- A single capability proof node.
structure CapProof where
  subject   : PrincipalId
  resource  : ResourceId
  rights    : Rights
  expiry    : Timestamp
  epoch     : Epoch
  issuer    : Option PrincipalId  -- None = root-issued
  sigBytes  : List Nat
  issuerKey : PrincipalId
  -- No `deriving Repr`: `rights : Rights` (a `Finset`) has no computable
  -- `Repr` instance, and this type isn't printed/`#eval`'d anywhere.

-- A revocation notice.
structure RevProof where
  targetHash : Nat  -- hash of the revoked CapProof
  revokedAt  : Timestamp
  sigBytes   : List Nat
  deriving Repr

-- An action request (canonical form). Protocol v2 (owner decision D2, MB-F1): the adapter builds this, so it
-- carries NO minimum epoch and NO revocations; those are the host's `TrustedState` below.
structure CanonicalAction where
  actorId        : PrincipalId
  resourceId     : ResourceId
  requiredRights : Rights
  caps           : List CapProof
  now            : Timestamp

-- The host's trusted state (Rust: `tcb::call_gate::TrustedState`, owned by the `CallGate`).
structure TrustedState where
  minEpoch    : Epoch
  revocations : List RevProof
  -- No `deriving Repr`: `requiredRights : Rights` is a `Finset` (see CapProof).

-- The decision type.
inductive Decision where
  | Permit : Decision
  | Deny   : String → Decision
  deriving Repr

end Authgate
