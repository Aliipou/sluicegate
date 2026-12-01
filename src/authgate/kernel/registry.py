"""
OwnershipRegistry with O(1) indexed claim lookup and conflict detection.

Claims are indexed by (holder_id, resource_id) for fast lookup.
When two entities hold conflicting write claims on the same resource,
the registry surfaces a ConflictRecord rather than silently failing.
Conflict resolution is an extensions concern (ConflictQueue in extensions.resolver).
"""
from __future__ import annotations

import copy
import threading
import weakref
from collections import defaultdict
from collections.abc import Callable
from dataclasses import dataclass, field

from authgate.kernel.entities import Entity, Resource, RightsClaim


@dataclass
class ConflictRecord:
    resource: Resource
    claimant_a: Entity
    claimant_b: Entity
    description: str


def _claim_key(holder: Entity, resource: Resource) -> tuple[str, str, str]:
    """C-1 fix: compound key includes AgentType so HUMAN(x) and MACHINE(x) don't collide."""
    return (holder.name, holder.kind.name, resource.name)


@dataclass
class OwnershipRegistry:
    _lock: threading.RLock = field(default_factory=threading.RLock, init=False, repr=False)
    _claims: list[RightsClaim] = field(default_factory=list)
    _index: dict[tuple[str, str, str], list[RightsClaim]] = field(
        default_factory=lambda: defaultdict(list), init=False, repr=False
    )
    _machine_owners: dict[Entity, Entity] = field(default_factory=dict)
    _conflicts: list[ConflictRecord] = field(default_factory=list)
    _conflict_hook: Callable[[ConflictRecord], None] | None = None
    _frozen: bool = field(default=False, init=False)
    # C-1 fix: track identity_token per (name, kind). If a token is set at
    # registration, any later Entity with the same name+kind but different/missing
    # token is rejected as an impersonation attempt.
    _identity_tokens: dict[tuple[str, str], str | None] = field(
        default_factory=dict, init=False, repr=False
    )
    # Live frozen snapshots of this registry (weak references). Revocations on
    # this registry are pushed into them; grants are not. See freeze().
    _snapshots: list[weakref.ref[OwnershipRegistry]] = field(
        default_factory=list, init=False, repr=False, compare=False
    )
    # For a snapshot: the live (unfrozen) registry it descends from. Snapshots of
    # snapshots register with this root, so an intermediate snapshot being
    # garbage-collected cannot cut a descendant off from revocations.
    _root: OwnershipRegistry | None = field(
        default=None, init=False, repr=False, compare=False
    )

    def __post_init__(self) -> None:
        # Rebuild index from any pre-populated _claims (e.g. snapshot copy)
        self._index = defaultdict(list)
        for claim in self._claims:
            self._index[_claim_key(claim.holder, claim.resource)].append(claim)

    def freeze(self) -> OwnershipRegistry:
        """
        Return an immutable snapshot of this registry.

        The returned registry has the same claims, owners, and conflicts
        as the original at the moment of freezing. Any attempt to mutate
        the snapshot (add_claim, delegate, register_machine) raises RuntimeError.

        Eliminates TOCTOU: freeze once, verify many times against the same state.

        Revocation is the one exception, by design: revoke_all / revoke_on_resource
        / revoke_cascading called on the original are also applied to every live
        snapshot. Revocation only removes authority, so it cannot reopen the
        window freezing closes (a grant appearing mid-verification); without it,
        an owner's revocation had no effect on a running FreedomVerifier built
        with the default freeze=True until the verifier was rebuilt
        (THREAT_MODEL.md OWN-8). Grants, delegations and registrations made after
        freezing are still NOT applied to snapshots.
        """
        # Lock order: root, then self. _propagate_revocation holds the root lock
        # while it applies a revocation, so a snapshot is either created before
        # the revocation (and registered in time to receive it) or after it (and
        # copies already-revoked state).
        root = self._root if self._frozen and self._root is not None else self
        with root._lock, self._lock:
            # Deep-copy claims so advance_epoch on the original cannot affect the snapshot.
            # copy.copy() creates independent RightsClaim objects; epoch mutations
            # on the original registry do not propagate to the frozen snapshot.
            snapshot = OwnershipRegistry(
                _claims=[copy.copy(c) for c in self._claims],
                _machine_owners=dict(self._machine_owners),
                _conflicts=list(self._conflicts),
            )
            snapshot._identity_tokens = dict(self._identity_tokens)  # C-1: preserve token registry
            snapshot._frozen = True
            snapshot._root = root
            root._snapshots = [r for r in root._snapshots if r() is not None]
            root._snapshots.append(weakref.ref(snapshot))
        return snapshot

    def _propagate_revocation(self, apply: Callable[[OwnershipRegistry], int]) -> None:
        """Apply a revocation to every live snapshot registered with this root.

        Holds this (root) registry's lock throughout; see freeze() for the order.
        """
        with self._lock:
            live = [r() for r in self._snapshots]
            self._snapshots = [r for r in self._snapshots if r() is not None]
            for snap in live:
                if snap is not None:
                    apply(snap)

    def _check_mutable(self) -> None:
        if self._frozen:
            raise RuntimeError(
                "Registry is frozen; mutations are not permitted on snapshots. "
                "Call freeze() on the original registry, then verify against the snapshot."
            )

    def _identity_key(self, entity: Entity) -> tuple[str, str]:
        return (entity.name, entity.kind.name)

    def _enroll_identity(self, entity: Entity) -> None:
        """
        Record or verify the identity_token for this (name, kind).
        First sighting: record the token.
        Subsequent sightings: must match the recorded token (C-1 impersonation defense).
        """
        key = self._identity_key(entity)
        if key not in self._identity_tokens:
            self._identity_tokens[key] = entity.identity_token
            return
        registered = self._identity_tokens[key]
        if registered != entity.identity_token:
            raise PermissionError(
                f"[C-1] IDENTITY_MISMATCH: {entity} presents identity_token={entity.identity_token!r} "
                f"but registered token is {registered!r}. "
                f"Impersonation attempt rejected."
            )

    def _identity_matches(self, entity: Entity) -> bool:
        """Read-only identity check: True if entity's token matches the registered one (or no token registered)."""
        key = self._identity_key(entity)
        if key not in self._identity_tokens:
            return True  # never registered — treat as new identity, not impersonation
        return self._identity_tokens[key] == entity.identity_token

    def set_conflict_hook(self, hook: Callable[[ConflictRecord], None]) -> None:
        self._conflict_hook = hook

    def _index_add(self, claim: RightsClaim) -> None:
        self._index[_claim_key(claim.holder, claim.resource)].append(claim)

    def _index_remove(self, claim: RightsClaim) -> None:
        key = _claim_key(claim.holder, claim.resource)
        try:
            self._index[key].remove(claim)
        except ValueError:  # pragma: no cover - defensive: callers only remove indexed claims
            pass
        if not self._index[key]:
            del self._index[key]

    def add_claim(self, claim: RightsClaim) -> None:
        """Assert a rights claim directly (ownership assertion, no attenuation check)."""
        self._check_mutable()
        with self._lock:
            self._enroll_identity(claim.holder)  # C-1: lock identity on first claim
            conflict = self._detect_conflict(claim)
            if conflict:
                self._conflicts.append(conflict)
                if self._conflict_hook:
                    self._conflict_hook(conflict)
            self._claims.append(claim)
            self._index_add(claim)

    def delegate(self, claim: RightsClaim, delegated_by: Entity) -> None:
        """
        Delegate a claim from delegated_by to claim.holder.

        Enforces the attenuation principle: you cannot grant authority you do not have.
          - delegated_by must hold a valid, delegatable claim on claim.resource
          - claim.can_read  requires delegated_by.can_read
          - claim.can_write requires delegated_by.can_write
          - claim.can_delegate requires delegated_by.can_delegate
          - claim.confidence <= delegated_by's best confidence

        This is the primitive that makes the ownership graph a real capability system
        rather than just annotations.
        """
        self._check_mutable()
        with self._lock:
            # find delegator's best delegatable claim on this resource — O(1) via index
            candidates = [
                c for c in self._index.get(_claim_key(delegated_by, claim.resource), [])
                if c.can_delegate and c.is_valid()
            ]
            if not candidates:
                raise PermissionError(
                    f"Attenuation violation: {delegated_by.name} holds no valid "
                    f"delegatable claim on {claim.resource}. Cannot delegate to "
                    f"{claim.holder.name}."
                )
            best = max(candidates, key=lambda c: c.confidence)

            if claim.can_read and not best.can_read:
                raise PermissionError(
                    f"Attenuation: {delegated_by.name} cannot delegate read on "
                    f"{claim.resource} (delegator lacks read)."
                )
            if claim.can_write and not best.can_write:
                raise PermissionError(
                    f"Attenuation: {delegated_by.name} cannot delegate write on "
                    f"{claim.resource} (delegator lacks write)."
                )
            if claim.can_delegate and not best.can_delegate:  # pragma: no cover - unreachable: candidates pre-filtered to can_delegate
                raise PermissionError(
                    f"Attenuation: {delegated_by.name} cannot sub-delegate "
                    f"{claim.resource} (delegator lacks delegate)."
                )
            if claim.confidence > best.confidence:
                raise PermissionError(
                    f"Attenuation: confidence {claim.confidence:.2f} exceeds "
                    f"{delegated_by.name}'s {best.confidence:.2f} on {claim.resource}."
                )

            # Stamp delegation lineage
            object.__setattr__(claim, "delegated_by", delegated_by) if hasattr(claim, "__dataclass_fields__") else None
            try:
                claim.delegated_by = delegated_by
            except (AttributeError, TypeError):  # pragma: no cover - defensive: RightsClaim is a mutable dataclass
                pass

            conflict = self._detect_conflict(claim)
            if conflict:
                self._conflicts.append(conflict)
                if self._conflict_hook:
                    self._conflict_hook(conflict)
            self._claims.append(claim)
            self._index_add(claim)

    def register_machine(self, machine: Entity, owner: Entity) -> None:
        self._check_mutable()
        if not machine.is_machine():
            raise TypeError(f"{machine.name} is not MACHINE.")
        if not owner.is_human():
            raise TypeError(f"{owner.name} is not HUMAN.")
        with self._lock:
            # C-1 fix: enroll identity tokens at registration. Same name+kind
            # with different tokens is rejected as impersonation.
            self._enroll_identity(machine)
            self._enroll_identity(owner)
            self._machine_owners[machine] = owner

    def claims_for(self, holder: Entity, resource: Resource) -> list[RightsClaim]:
        """O(k) where k = claims for this (holder, resource) pair — O(1) index lookup.

        C-1 fix: if the holder's identity_token does not match the registered token,
        this returns an empty list (impersonation attempt). The claims are not even
        considered.
        """
        with self._lock:
            if not self._identity_matches(holder):
                return []  # impersonation — no claims for this caller
            return [
                c for c in self._index.get(_claim_key(holder, resource), [])
                if c.is_valid()
            ]

    def _delegation_chain_valid(self, claim: RightsClaim) -> bool:
        """
        Validate a delegated claim's chain at verification time.

        Rules enforced (mirrors Rust TCB delegation invariants at Python layer):
          1. Self-delegation is forbidden (delegated_by == claim.holder).
          2. Delegator must hold an active valid claim with can_delegate=True
             whose scope CONTAINS the child's scope (scope attenuation).
          3. Child rights must be ⊆ delegator rights (attenuation invariant A6).
          4. Child confidence must be ≤ delegator confidence (anti-monotonicity T2).

        Scope lookup: searches all delegator claims regardless of resource name,
        accepting any claim whose scope_contains(parent_scope, child_scope) is True.
        This allows cross-resource delegation within a scope hierarchy.
        """
        from authgate.kernel.entities import scope_contains

        delegator = getattr(claim, "delegated_by", None)
        if delegator is None:
            return True
        if delegator == claim.holder:
            return False  # self-delegation forbidden (T3: DAG invariant)

        child_scope = claim.resource.scope

        # Search all delegator's valid delegatable claims — accept any whose scope
        # contains the child scope (supports cross-resource scope-based delegation).
        with self._lock:
            parent_candidates = [
                c for c in self._claims
                if (
                    c.holder == delegator
                    and c.can_delegate
                    and c.is_valid()
                    and scope_contains(c.resource.scope, child_scope)
                )
            ]

        if not parent_candidates:
            return False  # delegator has no valid delegatable claim covering child scope

        best_parent = max(parent_candidates, key=lambda c: c.confidence)

        # Attenuation: child rights ⊆ parent rights (A6)
        if claim.can_read and not best_parent.can_read:
            return False
        if claim.can_write and not best_parent.can_write:
            return False
        if claim.can_delegate and not best_parent.can_delegate:  # pragma: no cover - unreachable: parent_candidates pre-filtered to can_delegate
            return False

        # Anti-monotonicity: child confidence ≤ parent confidence (T2)
        if claim.confidence > best_parent.confidence:
            return False

        return True

    def best_claim(
        self, holder: Entity, resource: Resource, operation: str
    ) -> RightsClaim | None:
        from authgate.kernel.entities import scope_contains

        # A claim only covers the scope it was granted for: a claim on
        # ("scratch", "/tmp/bot/") must not cover ("scratch", "/etc/shadow").
        # claims_for() indexes by resource *name*, so scope is checked here.
        candidates = [
            c for c in self.claims_for(holder, resource)
            if c.covers(operation)
            and scope_contains(c.resource.scope, resource.scope)
            and self._delegation_chain_valid(c)
        ]
        if not candidates:
            return None
        return max(candidates, key=lambda c: c.confidence)

    def can_act(
        self, holder: Entity, resource: Resource, operation: str,
        min_epoch: int = 0,
    ) -> tuple[bool, float, str]:
        """Returns (permitted, confidence, reason).

        min_epoch: reject claims issued before this epoch (C-3 fix).
        Mirrors the Rust TCB's epoch-based primary revocation mechanism.
        """
        if resource.is_public and operation == "read":
            return True, 1.0, "public resource"
        claim = self.best_claim(holder, resource, operation)
        if claim is None:
            return False, 0.0, f"{holder.name} holds no valid {operation} claim on {resource}"
        if claim.epoch < min_epoch:
            return (
                False, 0.0,
                f"{holder.name} claim on {resource} is from epoch {claim.epoch} "
                f"but action requires min_epoch={min_epoch} — use advance_epoch() to reissue"
            )
        return True, claim.confidence, f"claim confidence={claim.confidence:.2f}"

    def advance_epoch(self, new_epoch: int, holder_name: str | None = None) -> int:
        """
        Epoch-based revocation: reissue all matching claims at new_epoch.

        Any action that sets min_epoch > old_epoch will reject old claims in O(1)
        without removing them from the registry. This mirrors the Rust TCB's
        primary revocation mechanism.

        holder_name=None: advance epoch for ALL claims (global revocation).
        holder_name=X: advance only claims held by X (targeted revocation).

        Returns count of claims updated.
        """
        self._check_mutable()
        with self._lock:
            updated = 0
            for claim in self._claims:
                if holder_name is None or claim.holder.name == holder_name:
                    if claim.epoch < new_epoch:
                        claim.epoch = new_epoch
                        updated += 1
            return updated

    def owner_of(self, machine: Entity) -> Entity | None:
        # C-1: an impersonator with same name but wrong/missing token has no owner
        if not self._identity_matches(machine):
            return None
        return self._machine_owners.get(machine)

    def open_conflicts(self) -> list[ConflictRecord]:
        return list(self._conflicts)

    def revoke_all(self, holder_name: str) -> int:
        """Revoke all claims held by holder_name. Returns count revoked.

        Also applied to live frozen snapshots (see freeze()).
        """
        self._check_mutable()
        with self._lock:
            n = self._revoke_all_impl(holder_name)
            self._propagate_revocation(lambda r: r._revoke_all_impl(holder_name))
        return n

    def _revoke_all_impl(self, holder_name: str) -> int:
        with self._lock:
            to_remove = [c for c in self._claims if c.holder.name == holder_name]
            for c in to_remove:
                self._index_remove(c)
            self._claims = [c for c in self._claims if c.holder.name != holder_name]
            return len(to_remove)

    def revoke_on_resource(self, holder_name: str, resource_name: str) -> int:
        """Revoke all claims held by holder_name on resource_name. Returns count revoked.

        Also applied to live frozen snapshots (see freeze()).
        """
        self._check_mutable()
        with self._lock:
            n = self._revoke_on_resource_impl(holder_name, resource_name)
            self._propagate_revocation(
                lambda r: r._revoke_on_resource_impl(holder_name, resource_name)
            )
        return n

    def _revoke_on_resource_impl(self, holder_name: str, resource_name: str) -> int:
        with self._lock:
            to_remove = [
                c for c in self._claims
                if c.holder.name == holder_name and c.resource.name == resource_name
            ]
            for c in to_remove:
                self._index_remove(c)
            self._claims = [
                c for c in self._claims
                if not (c.holder.name == holder_name and c.resource.name == resource_name)
            ]
            return len(to_remove)

    def revoke_cascading(self, holder_name: str) -> int:
        """
        Revoke holder_name's claims and all downstream delegations (BFS).

        Traverses the delegation lineage graph: any claim whose delegated_by chain
        includes holder_name is also revoked. Returns total count revoked.

        Also applied to live frozen snapshots (see freeze()).
        """
        self._check_mutable()
        with self._lock:
            n = self._revoke_cascading_impl(holder_name)
            self._propagate_revocation(lambda r: r._revoke_cascading_impl(holder_name))
        return n

    def _revoke_cascading_impl(self, holder_name: str) -> int:
        with self._lock:
            total = 0
            revoked_names: set[str] = {holder_name}
            queue = [holder_name]
            while queue:
                current = queue.pop(0)
                to_remove = [c for c in self._claims if c.holder.name == current]
                for c in to_remove:
                    self._index_remove(c)
                    # Queue downstream delegates: anyone who received authority from current
                    delegated_by = getattr(c, "delegated_by", None)
                    if delegated_by is None:
                        # Find claims where this holder was the source (delegated_by == current)
                        pass
                self._claims = [c for c in self._claims if c.holder.name != current]
                total += len(to_remove)

                # Find all claims delegated BY current to someone else
                downstream = [
                    c.holder.name for c in self._claims
                    if getattr(c, "delegated_by", None) is not None
                    and getattr(c, "delegated_by").name == current
                    and c.holder.name not in revoked_names
                ]
                for name in downstream:
                    revoked_names.add(name)
                    queue.append(name)
            return total

    def expire_stale(self) -> int:
        """Remove all expired claims. Returns count removed."""
        import time
        with self._lock:
            now = time.time()
            to_remove = [c for c in self._claims if c.expires_at is not None and c.expires_at <= now]
            for c in to_remove:
                self._index_remove(c)
            self._claims = [c for c in self._claims if c.expires_at is None or c.expires_at > now]
            return len(to_remove)

    def _detect_conflict(self, new_claim: RightsClaim) -> ConflictRecord | None:
        # Use index for O(k) conflict detection
        for existing in self._index.get(_claim_key(new_claim.holder, new_claim.resource), []):
            # Same holder — no conflict with self
            pass
        # Check all claims on the same resource for write conflicts with other holders
        for existing in self._claims:
            if (
                existing.resource == new_claim.resource
                and existing.holder != new_claim.holder
                and existing.can_write
                and new_claim.can_write
                and existing.is_valid()
            ):
                return ConflictRecord(
                    resource=new_claim.resource,
                    claimant_a=existing.holder,
                    claimant_b=new_claim.holder,
                    description=(
                        f"Conflicting write claims on {new_claim.resource}: "
                        f"{existing.holder.name} and {new_claim.holder.name}"
                    ),
                )
        return None
