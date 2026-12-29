#!/usr/bin/env python3
"""Independent SMT (Z3) model of Sluicegate's delegation-authority rules.

Written from the design documents, not by translating the Rust:
  * SEMANTICS.md section 4 "The Delegation Lattice": a hop is valid iff the
    delegator HOLDS the parent grant, the child is for the SAME resource, the
    parent grant CAN DELEGATE, the parent grant IS VALID, and every right of the
    child is a right of the parent.
  * formal/proofs/DELEGATION_CHAIN.md C1/C2: authority flows only downward and
    no chain yields more than the root grant.
  * authgate-kernel/src/tcb/mod.rs invariant list (INV-ATTENUATION,
    INV-RESOURCE-PROP, INV-EXPIRY, INV-EPOCH, INV-SIGCHAIN, INV-ROOTSIG) and the
    dag.rs module doc (depth: at most 16 delegations, i.e. 17 nodes).

Abstractions (the same ones the TLA+ spec uses):
  * a principal is an integer; "SHA-256(pubkey) = subject_id" becomes "the key
    of principal p identifies principal p" (hash injectivity);
  * a signature is the principal who produced it; it verifies under key k iff
    the signer is k; the root grant verifies only if the root principal signed;
  * "the parent is in the bundle and its stored hash is its content hash" is
    one Boolean per hop (parent_ok); "the leaf's stored hash is its content
    hash" is one Boolean (leaf_hash_ok);
  * rights are 64-bit vectors; times and epochs are unsigned 64-bit vectors.

What it checks (exit 1 if any expectation fails):
  1. Safety: for every property P, (chain accepted AND NOT P) is UNSAT, for
     every chain length 1..17 at once (the length is symbolic).
  2. Non-vacuity: witness queries that MUST be SAT (accepted chains of length 1,
     2 and 17; a permitted request; a child that outlives its parent).
  3. Mutation: with one rule dropped from the model, the property that rule
     protects MUST become SAT, and the counterexample model is printed.
     Dropping the subset check is the required one; the others are extra.

`--emit-samples N` additionally writes N solver-generated chains with the
model's verdict, for the differential test against the real Rust
`validate_chain` (authgate-kernel/tests/smt_differential.rs).
"""
from __future__ import annotations

import argparse
import json
import random
import sys
import time
from dataclasses import dataclass, replace

import z3

MAX_DELEGATIONS = 16                 # design: at most 16 delegations below the root grant
MAX_NODES = MAX_DELEGATIONS + 1      # i.e. at most 17 nodes including the root grant
SLOTS = MAX_NODES + 1                # one extra slot so an 18-node chain is expressible
NPRINC = 6                           # principals 0..5; principal 0 holds the root key
ROOT = 0
NRES = 4                             # resources 0..3
DELEGATE = 1 << 2                    # RIGHT_DELEGATE (types.rs bit 2)
BV = 64


@dataclass(frozen=True)
class Rules:
    """The design's per-node / per-hop rules. A mutant drops exactly one."""
    subset: bool = True       # child rights ⊆ parent rights
    delegate: bool = True     # parent grant holds the delegate right
    resource: bool = True     # same resource as the parent grant
    identity: bool = True     # delegator is the holder (subject) of the parent grant
    expiry: bool = True       # every node unexpired at `now` (D-03: now < expiry, exclusive)
    epoch: bool = True        # every node's epoch >= min_epoch
    signature: bool = True    # every node signed by the key it claims (root: root key)
    parent: bool = True       # parent present in the bundle with a matching content hash
    depth: bool = True        # at most 16 delegations
    leaf_hash: bool = True    # leaf's stored id is its content hash
    narrow: bool = True       # D-28: child expiry <= parent expiry and child epoch >= parent epoch


SPEC = Rules()


class Chain:
    """A symbolic bundle laid out as a chain: slot 0 is the leaf, slot i+1 is
    slot i's parent. `n` slots are present."""

    def __init__(self, tag: str = "c"):
        self.tag = tag
        mk = lambda name: z3.BitVec(f"{tag}_{name}", BV)
        self.n = z3.Int(f"{tag}_n")
        self.min_epoch = mk("min_epoch")
        self.now = mk("now")
        self.leaf_hash_ok = z3.Bool(f"{tag}_leaf_hash_ok")
        self.rights = [mk(f"rights{i}") for i in range(SLOTS)]
        self.expiry = [mk(f"expiry{i}") for i in range(SLOTS)]
        self.epoch = [mk(f"epoch{i}") for i in range(SLOTS)]
        self.resource = [z3.Int(f"{tag}_resource{i}") for i in range(SLOTS)]
        self.subject = [z3.Int(f"{tag}_subject{i}") for i in range(SLOTS)]
        self.claimed = [z3.Int(f"{tag}_claimed{i}") for i in range(SLOTS)]
        self.signer = [z3.Int(f"{tag}_signer{i}") for i in range(SLOTS)]
        self.is_root = [z3.Bool(f"{tag}_is_root{i}") for i in range(SLOTS)]
        self.parent_ok = [z3.Bool(f"{tag}_parent_ok{i}") for i in range(SLOTS)]

    def domain(self):
        cs = [self.n >= 1, self.n <= SLOTS]
        for i in range(SLOTS):
            cs += [self.resource[i] >= 0, self.resource[i] < NRES]
            for v in (self.subject[i], self.claimed[i], self.signer[i]):
                cs += [v >= 0, v < NPRINC]
        return z3.And(cs)

    # ---- the rules -------------------------------------------------------
    def node_ok(self, i, rules: Rules, now=None, min_epoch=None):
        now = self.now if now is None else now
        min_epoch = self.min_epoch if min_epoch is None else min_epoch
        cs = [i < self.n]
        if rules.expiry:
            cs.append(z3.UGT(self.expiry[i], now))   # D-03: valid iff now < expiry
        if rules.epoch:
            cs.append(z3.UGE(self.epoch[i], min_epoch))
        return z3.And(cs)

    def root_ok(self, i, rules: Rules):
        cs = [self.is_root[i]]
        if rules.signature:
            cs.append(self.signer[i] == ROOT)
        return z3.And(cs)

    def hop_ok(self, i, rules: Rules):
        """Node i is a delegation whose parent is node i+1."""
        assert i + 1 < SLOTS
        child, par = i, i + 1
        cs = [z3.Not(self.is_root[child]), par < self.n]
        if rules.signature:
            cs.append(self.signer[child] == self.claimed[child])
        if rules.parent:
            cs.append(self.parent_ok[child])
        if rules.resource:
            cs.append(self.resource[child] == self.resource[par])
        if rules.identity:
            cs.append(self.claimed[child] == self.subject[par])
        if rules.subset:
            cs.append(self.rights[child] & ~self.rights[par] == 0)
        if rules.delegate:
            cs.append(self.rights[par] & DELEGATE != 0)
        if rules.narrow:   # D-28
            cs.append(z3.ULE(self.expiry[child], self.expiry[par]))
            cs.append(z3.UGE(self.epoch[child], self.epoch[par]))
        return z3.And(cs)

    def accepts_from(self, i, start, rules: Rules, now=None, min_epoch=None):
        """The chain starting at slot `start` is accepted, walking from slot i."""
        if i >= SLOTS:
            return z3.BoolVal(False)
        cs = [self.node_ok(i, rules, now, min_epoch)]
        if rules.depth and i - start > MAX_DELEGATIONS:
            return z3.BoolVal(False)
        alts = [self.root_ok(i, rules)]
        if i + 1 < SLOTS:
            alts.append(z3.And(self.hop_ok(i, rules),
                               self.accepts_from(i + 1, start, rules, now, min_epoch)))
        cs.append(z3.Or(alts))
        return z3.And(cs)

    def valid(self, rules: Rules = SPEC, now=None, min_epoch=None):
        leaf = self.leaf_hash_ok if rules.leaf_hash else z3.BoolVal(True)
        return z3.And(leaf, self.accepts_from(0, 0, rules, now, min_epoch))

    # ---- shape helpers ---------------------------------------------------
    def root_at(self, k):
        """Slot k is the first root-kind slot and is present."""
        return z3.And([k < self.n, self.is_root[k]] +
                      [z3.Not(self.is_root[j]) for j in range(k)])

    def over_path(self, body):
        """For whatever k is the root slot, body(k) holds."""
        return z3.And([z3.Implies(self.root_at(k), body(k)) for k in range(SLOTS)])

    def intersection(self, k):
        acc = self.rights[0]
        for j in range(1, k + 1):
            acc = acc & self.rights[j]
        return acc

    def permit(self, required, actor, res, rules: Rules = SPEC):
        """Engine-level permit for the leaf (INV-SUBJECT, INV-RESOURCE, rights coverage)."""
        return z3.And(self.valid(rules), self.subject[0] == actor,
                      self.resource[0] == res, required & ~self.rights[0] == 0)


def subset(a, b):
    return a & ~b == 0


# ---- properties ----------------------------------------------------------
# Each returns (premise, conclusion) over a fresh chain. Safety means
# premise AND NOT conclusion is UNSAT; the premise alone must be SAT.

def p_attenuation(c, rules):
    concl = c.over_path(lambda k: z3.And([subset(c.rights[i], c.rights[j])
                                          for j in range(k + 1) for i in range(j)] or [True]))
    return c.valid(rules), concl


def p_root_bounded(c, rules):
    return c.valid(rules), c.over_path(lambda k: subset(c.rights[0], c.rights[k]))


def p_intersection(c, rules):
    req = z3.BitVec("req", BV)
    concl = c.over_path(lambda k: z3.And(c.rights[0] == c.intersection(k),
                                         z3.Implies(subset(req, c.rights[0]),
                                                    subset(req, c.intersection(k)))))
    return c.valid(rules), concl


def p_temporal(c, rules):
    concl = c.over_path(lambda k: z3.And([z3.And(z3.UGT(c.expiry[j], c.now),
                                                 z3.UGE(c.epoch[j], c.min_epoch))
                                          for j in range(k + 1)]))
    return c.valid(rules), concl


def p_time_monotone(c, rules):
    """Accepted at `now` and min_epoch m  =>  accepted at any earlier time and any m' <= m."""
    t2, m2 = z3.BitVec("t2", BV), z3.BitVec("m2", BV)
    prem = z3.And(c.valid(rules), z3.ULE(t2, c.now), z3.ULE(m2, c.min_epoch))
    return prem, c.valid(rules, now=t2, min_epoch=m2)


def p_effective_expiry(c, rules):
    """Accepted at time t  =>  t < the expiry of EVERY node on the path (D-03), so a
    child's effective lifetime never exceeds any ancestor's (the design's
    "child expiry <= parent expiry", stated for the lifetime that matters; the
    stored field itself is ordered too since D-28, see p_narrow)."""
    t2 = z3.BitVec("t2", BV)
    concl = c.over_path(lambda k: z3.And([z3.ULT(t2, c.expiry[j]) for j in range(k + 1)]))
    return c.valid(rules, now=t2), concl


def p_narrow(c, rules):
    """D-28: along an accepted path every stored expiry is <= its parent's and every epoch >= its parent's."""
    concl = c.over_path(lambda k: z3.And([z3.And(z3.ULE(c.expiry[i], c.expiry[i + 1]),
                                                 z3.UGE(c.epoch[i], c.epoch[i + 1]))
                                          for i in range(k)] or [True]))
    return c.valid(rules), concl


def p_resource(c, rules):
    concl = c.over_path(lambda k: z3.And([c.resource[j] == c.resource[0] for j in range(k + 1)]))
    return c.valid(rules), concl


def p_identity(c, rules):
    """Root grant signed by the root key; every delegation signed by the holder
    of its parent grant; hence no principal outside {root} ∪ {holders of
    ancestor grants} signed anything on the path."""
    def body(k):
        cs = [c.signer[k] == ROOT]
        for i in range(k):
            cs.append(c.signer[i] == c.subject[i + 1])
            cs.append(z3.Or([c.signer[i] == ROOT] + [c.signer[i] == c.subject[j]
                                                     for j in range(1, k + 1)]))
        return z3.And(cs)
    return c.valid(rules), c.over_path(body)


def p_delegate(c, rules):
    concl = c.over_path(lambda k: z3.And([c.rights[j] & DELEGATE != 0
                                          for j in range(1, k + 1)] or [True]))
    return c.valid(rules), concl


def p_depth(c, rules):
    return c.valid(rules), z3.Or([c.root_at(k) for k in range(MAX_NODES)])


def p_composition_suffix(c, rules):
    """A delegation's parent grant is itself an accepted chain."""
    return z3.And(c.valid(rules), z3.Not(c.is_root[0])), c.accepts_from(1, 1, rules)


def p_composition_extend(c, rules):
    """Adding one rule-abiding hop onto an accepted chain is accepted, unless
    and only unless the result would exceed 17 nodes."""
    prem = z3.And(c.accepts_from(1, 1, rules), c.leaf_hash_ok,
                  c.node_ok(0, rules), c.hop_ok(0, rules))
    return prem, z3.Or(c.valid(rules), c.root_at(MAX_NODES))


def p_policy(c, rules):
    """A permit is backed by the root grant: required ⊆ root rights, resource is
    the root grant's, the actor holds the leaf; and permits are downward closed
    in the required rights."""
    req, req2 = z3.BitVec("req", BV), z3.BitVec("req2", BV)
    actor, res = z3.Int("actor"), z3.Int("res")
    prem = z3.And(c.permit(req, actor, res, rules), subset(req2, req))
    concl = z3.And(c.over_path(lambda k: z3.And(subset(req, c.rights[k]),
                                                c.resource[k] == res)),
                   c.subject[0] == actor, c.permit(req2, actor, res, rules))
    return prem, concl


PROPERTIES = {
    "attenuation (every child ⊆ every ancestor)": p_attenuation,
    "root-bounded authority (leaf ⊆ root grant)": p_root_bounded,
    "rights intersection (leaf = ∩ path, req ⊆ leaf ⇒ req ⊆ ∩)": p_intersection,
    "temporal: every node unexpired and epoch >= min_epoch": p_temporal,
    "temporal: accepted later ⇒ accepted earlier / lower floor": p_time_monotone,
    "temporal: effective expiry <= every ancestor's expiry": p_effective_expiry,
    "D-28: stored expiry and epoch narrow along the chain": p_narrow,
    "resource binding along the whole chain": p_resource,
    "identity: each hop signed by the parent's holder": p_identity,
    "delegate right on every parent": p_delegate,
    "depth: at most 17 nodes": p_depth,
    "composition: parent grant is itself accepted": p_composition_suffix,
    "composition: valid hop + accepted chain ⇒ accepted (or 18 nodes)": p_composition_extend,
    "policy consistency: permit backed by root grant, downward closed": p_policy,
}

# Rule dropped -> property it protects (must become SAT, i.e. a counterexample).
MUTANTS = [
    ("subset", "attenuation (every child ⊆ every ancestor)"),       # required
    ("subset", "root-bounded authority (leaf ⊆ root grant)"),
    ("delegate", "delegate right on every parent"),
    ("resource", "resource binding along the whole chain"),
    ("identity", "identity: each hop signed by the parent's holder"),
    ("signature", "identity: each hop signed by the parent's holder"),
    ("expiry", "temporal: every node unexpired and epoch >= min_epoch"),
    ("expiry", "temporal: effective expiry <= every ancestor's expiry"),
    ("epoch", "temporal: every node unexpired and epoch >= min_epoch"),
    ("depth", "depth: at most 17 nodes"),
    ("narrow", "D-28: stored expiry and epoch narrow along the chain"),
]


def solver():
    s = z3.Solver()
    s.set("timeout", 600_000)
    return s


def check(constraints):
    s = solver()
    s.add(*constraints)
    t0 = time.monotonic()
    r = s.check()
    check.last_secs = time.monotonic() - t0
    return r, s


def print_model(c: Chain, m: z3.ModelRef, out=sys.stdout):
    ev = lambda e: m.eval(e, model_completion=True)
    n = ev(c.n).as_long()
    print(f"    n={n} now={ev(c.now)} min_epoch={ev(c.min_epoch)} "
          f"leaf_hash_ok={ev(c.leaf_hash_ok)}", file=out)
    last = min(n, SLOTS) - 1
    for i in range(min(n, SLOTS)):
        if z3.is_true(ev(c.is_root[i])):
            last = i
            break
    for i in range(last + 1):   # the walked path: leaf .. first root slot
        print(f"    slot {i}: {'ROOT ' if z3.is_true(ev(c.is_root[i])) else 'DELEG'} "
              f"rights={ev(c.rights[i]).as_long():#x} expiry={ev(c.expiry[i])} "
              f"epoch={ev(c.epoch[i])} res={ev(c.resource[i])} subject={ev(c.subject[i])} "
              f"claimed={ev(c.claimed[i])} signer={ev(c.signer[i])} "
              f"parent_ok={ev(c.parent_ok[i])}", file=out)


def witnesses():
    """Queries that MUST be SAT, so the safety results are not vacuous."""
    out = []
    c = Chain("w")
    base = [c.domain()]
    out.append(("accepted 1-node chain (root grant)", base + [c.valid(), c.n == 1]))
    out.append(("accepted 2-node chain", base + [c.valid(), c.root_at(1)]))
    out.append(("accepted 17-node chain (16 delegations)", base + [c.valid(), c.root_at(16)]))
    out.append(("accepted chain with a non-trivial attenuation",
                base + [c.valid(), c.root_at(2), c.rights[0] != c.rights[2], c.rights[0] != 0]))
    out.append(("permitted request", base + [c.permit(z3.BitVecVal(1, BV), z3.IntVal(3),
                                                       z3.IntVal(1))]))
    out.append(("D-28: child expiring with its parent and in a newer epoch is accepted",
                base + [c.valid(), c.root_at(1), c.expiry[0] == c.expiry[1], z3.UGT(c.epoch[0], c.epoch[1])]))
    out.append(("boundary: expiry == now + 1 and epoch == min_epoch accepted (D-03)",
                base + [c.valid(), c.n == 1, c.expiry[0] == c.now + 1, c.epoch[0] == c.min_epoch]))
    return out


def expectations():
    """Queries that MUST be UNSAT (D-03: a node is expired AT its expiry)."""
    c = Chain("x")
    d = Chain("y")
    e = Chain("z")
    return [("boundary: expiry == now is refused (D-03)",
             [c.domain(), c.valid(), c.n == 1, c.expiry[0] == c.now]),
            ("D-28: a child whose stored expiry exceeds its parent's is refused",
             [d.domain(), d.valid(), d.root_at(1), z3.UGT(d.expiry[0], d.expiry[1])]),
            ("D-28: a child from an older epoch than its parent is refused",
             [e.domain(), e.valid(), e.root_at(1), z3.ULT(e.epoch[0], e.epoch[1])])]


def run_checks(rules: Rules = SPEC) -> bool:
    """`rules` is SPEC except in the gate's self-test (--break-rule), where the
    safety section MUST then fail."""
    ok = True
    print(f"z3 {z3.get_version_string()}; chains of 1..{MAX_NODES} nodes "
          f"({SLOTS} slots), {NPRINC} principals, 64-bit rights")
    print("\n== Witnesses (must be SAT)")
    for name, cs in witnesses():
        r, _ = check(cs)
        good = r == z3.sat
        ok &= good
        print(f"  [{'ok' if good else 'FAIL'}] {name}: {r} ({check.last_secs:.1f}s)")

    print("\n== Expectations (must be UNSAT)")
    for name, cs in expectations():
        r, _ = check(cs)
        good = r == z3.unsat
        ok &= good
        print(f"  [{'ok' if good else 'FAIL'}] {name}: {r} ({check.last_secs:.1f}s)")

    print("\n== Safety (negation must be UNSAT; premise must be SAT)")
    for name, prop in PROPERTIES.items():
        c = Chain("p")
        prem, concl = prop(c, rules)
        r_prem, _ = check([c.domain(), prem])
        r_neg, s = check([c.domain(), prem, z3.Not(concl)])
        good = r_prem == z3.sat and r_neg == z3.unsat
        ok &= good
        print(f"  [{'ok' if good else 'FAIL'}] {name}: premise {r_prem}, negation {r_neg} "
              f"({check.last_secs:.1f}s)")
        if r_neg == z3.sat:
            print_model(c, s.model())

    print("\n== Mutation (rule dropped ⇒ the solver MUST find a counterexample, printed)")
    for rule, pname in MUTANTS:
        c = Chain("m")
        prem, concl = PROPERTIES[pname](c, replace(SPEC, **{rule: False}))
        r, s = check([c.domain(), prem, z3.Not(concl)])
        good = r == z3.sat
        ok &= good
        print(f"  [{'ok' if good else 'FAIL'}] drop '{rule}' vs '{pname}': {r} ({check.last_secs:.1f}s)")
        if r == z3.sat:
            print_model(c, s.model())
    return ok


# ---- differential samples -------------------------------------------------
CATEGORIES = ["accept", "subset", "delegate", "resource", "identity", "signature",
              "expiry", "epoch", "parent", "depth", "leaf_hash", "truncated", "narrow"]


def sample_constraints(c: Chain, cat: str, rng: random.Random):
    cs = [c.domain()]
    if cat == "accept":
        cs.append(c.valid())
    elif cat == "truncated":
        # every present slot is a delegation: the walk runs off the bundle
        cs.append(z3.Not(c.valid()))
        cs += [z3.Implies(i < c.n, z3.Not(c.is_root[i])) for i in range(SLOTS)]
    else:
        # exactly the dropped rule is what rejects this chain
        cs += [z3.Not(c.valid()), c.valid(replace(SPEC, **{cat: False}))]
    return cs


def hints(c: Chain, cat: str, rng: random.Random):
    """Random suggestions; dropped if they make the query UNSAT."""
    hs = []
    hi = SLOTS if cat in ("depth", "truncated") else MAX_NODES
    n = SLOTS if cat == "depth" else rng.randint(1, hi)
    hs.append(c.n == n)
    if cat not in ("depth", "truncated") and rng.random() < 0.8:
        hs.append(c.root_at(n - 1))              # walk the whole bundle
    root_rights = rng.getrandbits(64) | (DELEGATE if rng.random() < 0.9 else 0)
    hs.append(c.rights[n - 1] == root_rights)
    hs.append(c.rights[0] == (root_rights & rng.getrandbits(64)))
    now = rng.choice([0, 1, 1000, rng.getrandbits(32), 2**64 - 1])
    hs.append(c.now == now)
    hs.append(c.min_epoch == rng.choice([0, 1, 7, rng.getrandbits(16)]))
    j = rng.randrange(n)
    if rng.random() < 0.5:
        hs.append(c.expiry[j] == c.now)          # boundary
    else:
        hs.append(c.epoch[j] == c.min_epoch)     # boundary
    hs.append(c.subject[0] == rng.randrange(1, NPRINC))
    return hs


def model_to_sample(c: Chain, m: z3.ModelRef, cat: str, verdict: bool):
    ev = lambda e: m.eval(e, model_completion=True)
    n = ev(c.n).as_long()
    nodes = []
    for i in range(n):
        nodes.append({
            "rights": ev(c.rights[i]).as_long(),
            "expiry": ev(c.expiry[i]).as_long(),
            "epoch": ev(c.epoch[i]).as_long(),
            "resource": ev(c.resource[i]).as_long(),
            "subject": ev(c.subject[i]).as_long(),
            "claimed": ev(c.claimed[i]).as_long(),
            "signer": ev(c.signer[i]).as_long(),
            "is_root": z3.is_true(ev(c.is_root[i])),
            "parent_ok": z3.is_true(ev(c.parent_ok[i])),
        })
    return {"category": cat, "expected_accept": verdict, "n": n,
            "now": ev(c.now).as_long(), "min_epoch": ev(c.min_epoch).as_long(),
            "leaf_hash_ok": z3.is_true(ev(c.leaf_hash_ok)), "nodes": nodes}


def emit_samples(count: int, seed: int, path: str) -> bool:
    rng = random.Random(seed)
    samples = []
    for k in range(count):
        cat = CATEGORIES[k % len(CATEGORIES)]
        c = Chain("s")
        z3.set_param("smt.random_seed", rng.randrange(2**31))
        base = sample_constraints(c, cat, rng)
        hs = hints(c, cat, rng)
        m = None
        while True:
            s = solver()
            s.add(*base, *hs)
            if s.check() == z3.sat:
                m = s.model()
                break
            if not hs:
                break
            hs.pop()
        if m is None:
            print(f"  sample {k} ({cat}): UNSAT even without hints", file=sys.stderr)
            return False
        verdict = z3.is_true(m.eval(c.valid(), model_completion=True))
        if verdict != (cat == "accept"):
            print(f"  sample {k} ({cat}): model verdict {verdict} contradicts category",
                  file=sys.stderr)
            return False
        samples.append(model_to_sample(c, m, cat, verdict))
    with open(path, "w", encoding="utf-8") as f:
        json.dump({"seed": seed, "generator": "formal/smt/authority_smt.py",
                   "z3": z3.get_version_string(), "samples": samples}, f, indent=1)
        f.write("\n")
    counts = {cat: sum(1 for s in samples if s["category"] == cat) for cat in CATEGORIES}
    print(f"wrote {len(samples)} samples to {path}: {counts}")
    return True


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--emit-samples", type=int, default=0, metavar="N")
    ap.add_argument("--seed", type=int, default=1)
    ap.add_argument("--out", default="differential_samples.json")
    ap.add_argument("--break-rule", choices=sorted(Rules.__dataclass_fields__),
                    help="gate self-test: check the safety properties against a model "
                         "with this rule dropped; the run MUST then exit 1")
    ap.add_argument("--skip-checks", action="store_true",
                    help="only emit samples (the checks still run in CI's smt job)")
    args = ap.parse_args()
    ok = True
    if not args.skip_checks:
        rules = replace(SPEC, **{args.break_rule: False}) if args.break_rule else SPEC
        if args.break_rule:
            print(f"SELF-TEST: safety checked against a model WITHOUT '{args.break_rule}'")
        ok = run_checks(rules)
        print("\nRESULT:", "ALL EXPECTATIONS MET" if ok else "EXPECTATION FAILED")
    if args.emit_samples:
        ok &= emit_samples(args.emit_samples, args.seed, args.out)
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
