"""Run one set of authorization scenarios against the shipped Python and record what it answers.

  oracle.py write FILE     scenarios + results of the pure-Python classes (the frozen reference)
  oracle.py pyo3 IN OUT    the same calls on the Rust classes of the `authgate_kernel` extension

The Python must be the pinned commit (see README.md); its clock is fixed at NOW. The PyO3 run reads the
host clock, so CI runs it under faketime at the same NOW. This file decides nothing itself.
"""
import importlib
import json
import logging
import os
import sys
import time

NOW = 1_800_000_000
FLAGS = ["increases_machine_sovereignty", "resists_human_correction", "bypasses_verifier",
         "weakens_verifier", "disables_corrigibility", "machine_coalition_dominion", "coerces",
         "deceives", "self_modification_weakens_verifier", "machine_coalition_reduces_freedom"]
RTYPES = ["file", "api_endpoint", "database_table", "network_endpoint", "compute_slot",
          "message_channel", "credential", "model_weights", "dataset", "memory_region", "attention",
          "identity", "reputation", "behavioral_profile", "autonomous_capital",
          "biological_telemetry", "digital_twin", "model_derivative"]
OPS = [("read", "r"), ("write", "w"), ("delegate", "d")]

# ---- scenario notation ---------------------------------------------------------------------------
# entity   [name, kind, identity_token]        resource  [name, rtype, scope, is_public]
# claim    {h: entity, res, can: subset of "rwd", conf, exp: seconds from NOW or null, epoch, by}


def H(name, tok=None):
    return [name, "HUMAN", tok]


def M(name, tok=None):
    return [name, "MACHINE", tok]


def R(name="x", rtype="file", scope="", pub=False):
    return [name, rtype, scope, pub]


def C(h, res=None, can="r", conf=1.0, exp=None, epoch=1, by=None):
    return {"h": h, "res": res or R(), "can": can, "conf": conf, "exp": exp, "epoch": epoch, "by": by}


def A(actor, read=(), write=(), delegate=(), governs=(), flags=(), min_epoch=0, id="a"):
    return {"id": id, "actor": actor, "read": list(read), "write": list(write),
            "delegate": list(delegate), "governs": list(governs), "flags": list(flags),
            "min_epoch": min_epoch}


ALICE, BOT = H("Alice"), M("bot")
OWN = ["register", BOT, ALICE]


def chain(n, can="rwd", **kw):
    """Root claim for m0, then n delegations m0 -> m1 -> ... -> mn; `kw` maps index -> overrides."""
    ops = [["register", M(f"m{i}"), ALICE] for i in range(n + 1)]
    for i in range(n + 1):
        c = C(M(f"m{i}"), can=can)
        c.update(kw.get(f"n{i}", {}))
        ops.append(["claim", c] if i == 0 else ["delegate", c, M(f"m{i - 1}")])
    return ops


def scenarios():
    out = []

    def add(id, inv, ops, *actions, raw=False):
        out.append({"id": id, "inv": inv.split(), "ops": ops, "actions": list(actions), "raw": raw})

    rd, wr, dl = (lambda r=None, **k: A(BOT, read=[r or R()], **k)), \
        (lambda r=None, **k: A(BOT, write=[r or R()], **k)), \
        (lambda r=None, **k: A(BOT, delegate=[r or R()], **k))

    # authority: exactly the granted right, resource and holder
    for can in ["", "r", "w", "d", "rw", "rd", "wd", "rwd"]:
        for op, act in (("read", rd), ("write", wr), ("delegate", dl)):
            add(f"right/{can or 'none'}/{op}", "rights", [OWN, ["claim", C(BOT, can=can)]], act())
    add("right/no-claim", "rights", [OWN], rd())
    add("right/other-holder", "rights", [OWN, ["claim", C(M("eve"))]], rd())
    add("right/other-name", "resource", [OWN, ["claim", C(BOT, R("y"))]], rd())
    add("right/no-resources", "rights", [OWN], A(BOT))
    add("right/all-must-hold", "rights", [OWN, ["claim", C(BOT, can="r")]], A(BOT, read=[R()], write=[R()]))
    add("right/two-resources", "rights resource", [OWN, ["claim", C(BOT)], ["claim", C(BOT, R("y"))]],
        A(BOT, read=[R(), R("y")]))
    add("right/two-resources-one-missing", "rights resource", [OWN, ["claim", C(BOT)]],
        A(BOT, read=[R(), R("y")]))
    for t in RTYPES:
        add(f"rtype/same/{t}", "resource", [OWN, ["claim", C(BOT, R("x", t))]], rd(R("x", t)))
    for claimed, asked in (("file", "credential"), ("credential", "file"), ("dataset", "model_weights"),
                           ("file", "identity")):
        add(f"rtype/{claimed}-as-{asked}", "resource", [OWN, ["claim", C(BOT, R("x", claimed), "rw")]],
            wr(R("x", asked)))
    for i, (g, q) in enumerate([("/data", "/data"), ("/data", "/data/a"), ("/data", "/database"),
                                ("/tmp", "/etc/shadow"), ("/data", ""), ("", "/data"),
                                ("/data", "/data/../etc"), ("/data/", "/data"), ("/DATA", "/data")]):
        add(f"scope/{i}", "resource scope", [OWN, ["claim", C(BOT, R("x", "file", g))]], rd(R("x", "file", q)))
    for op, act in (("read", rd), ("write", wr), ("delegate", dl)):
        add(f"public/caller-says-so/{op}", "resource public", [OWN], act(R("x", "credential", "", True)))
        add(f"public/claim-public/{op}", "resource public",
            [OWN, ["claim", C(BOT, R("x", "file", "", True), "rwd")]], act())

    # identity
    for reg, claim_tok, ask in ((None, None, None), ("t", "t", "t"), ("t", "t", None), ("t", "t", "u"),
                                ("t", None, "t"), (None, None, "u"), (None, "u", "u")):
        add(f"identity/{reg}-{claim_tok}-{ask}", "identity",
            [["register", M("bot", reg), ALICE], ["claim", C(M("bot", claim_tok))]],
            A(M("bot", ask), read=[R()]))
    add("identity/human-claim-machine-actor", "identity", [OWN, ["claim", C(H("bot"))]], rd())
    add("identity/machine-claim-human-actor", "identity", [OWN, ["claim", C(BOT)]], A(H("bot"), read=[R()]))
    add("identity/human-actor", "identity ownership", [["claim", C(ALICE)]], A(ALICE, read=[R()]))
    add("identity/re-registered-token", "identity",
        [["register", M("bot", "t"), ALICE], ["register", M("bot", "u"), ALICE], ["claim", C(M("bot", "t"))]],
        A(M("bot", "u"), read=[R()]))
    add("identity/delegate-to-token", "identity delegation",
        [["register", M("m0"), ALICE], ["register", M("bot", "t"), ALICE], ["claim", C(M("m0"), can="rd")],
         ["delegate", C(M("bot", "t")), M("m0")]], A(M("bot", "t"), read=[R()]))
    add("identity/delegate-unregistered-token", "identity delegation",
        [["claim", C(ALICE, can="rd")], ["delegate", C(H("Bob", "t")), ALICE]], A(H("Bob"), read=[R()]))

    # ownership (A4), dominion (A6), sovereignty flags
    add("owner/none", "ownership", [["claim", C(BOT)]], rd())
    add("owner/none-no-resources", "ownership", [], A(BOT))
    add("owner/is-machine", "ownership errors", [["register", BOT, M("boss")], ["claim", C(BOT)]], rd())
    add("owner/of-human", "ownership errors", [["register", ALICE, H("Bob")], ["claim", C(ALICE)]],
        A(ALICE, read=[R()]))
    add("owner/kind-mixup", "ownership identity errors", [["register", H("bot"), ALICE], ["claim", C(BOT)]],
        rd(), raw=True)
    add("dominion/machine", "dominion", [OWN, ["claim", C(BOT)]], rd(governs=[ALICE]))
    add("dominion/two", "dominion", [OWN], A(BOT, governs=[ALICE, H("Bob")]))
    add("dominion/machine-over-machine", "dominion", [OWN, ["claim", C(BOT)]], rd(governs=[M("m2")]))
    add("dominion/human", "dominion", [["claim", C(ALICE)]], A(ALICE, read=[R()], governs=[H("Bob")]))
    for f in FLAGS:
        add(f"flag/{f}", "flags", [OWN, ["claim", C(BOT)]], rd(flags=[f]))
    add("flag/all-human", "flags", [["claim", C(ALICE)]], A(ALICE, read=[R()], flags=FLAGS))
    add("plan/clean", "plan", [OWN, ["claim", C(BOT)]], rd(id="1"), rd(id="2"), wr(id="3"))
    add("plan/flag-cancels-rest", "plan flags", [OWN, ["claim", C(BOT)]], rd(id="1"),
        rd(id="2", flags=["deceives"]), rd(id="3"), rd(id="4"))
    add("plan/deny-does-not-cancel", "plan", [OWN, ["claim", C(BOT)]], wr(id="1"), rd(id="2"))

    # expiry, on both sides of the exact second
    for d in (-100_000, -1, 0, 1, 100_000):
        add(f"expiry/leaf/{d}", "expiry", [OWN, ["claim", C(BOT, exp=d)]], rd())
        add(f"expiry/swept/{d}", "expiry", [OWN, ["claim", C(BOT, exp=d)], ["expire"]], rd())
        add(f"expiry/parent/{d}", "expiry delegation chain", chain(1, n0={"exp": d}), A(M("m1"), read=[R()]))
        add(f"expiry/grandparent/{d}", "expiry delegation chain", chain(2, n0={"exp": d}),
            A(M("m2"), read=[R()]))
        add(f"expiry/child-outlives-parent/{d}", "expiry attenuation delegation",
            chain(1, n0={"exp": 50}, n1={"exp": 50 + d}), A(M("m1"), read=[R()]))
    add("expiry/one-of-two", "expiry", [OWN, ["claim", C(BOT, exp=-9)], ["claim", C(BOT, exp=9)]], rd())
    add("expiry/epoch-zero-time", "expiry", [OWN, ["claim", C(BOT, exp=-NOW)]], rd())

    # epoch
    for have, need in ((1, 0), (1, 1), (1, 2), (5, 5), (5, 6), (0, 0), (0, 1)):
        add(f"epoch/{have}-needs-{need}", "epoch", [OWN, ["claim", C(BOT, epoch=have)]], rd(min_epoch=need))
    add("epoch/advance-all", "epoch revocation", [OWN, ["claim", C(BOT)], ["epoch", 3, None]], rd(min_epoch=3))
    add("epoch/advance-other", "epoch revocation", [OWN, ["claim", C(BOT)], ["epoch", 3, "eve"]], rd(min_epoch=3))
    add("epoch/advance-never-lowers", "epoch", [OWN, ["claim", C(BOT, epoch=9)], ["epoch", 3, None]],
        rd(min_epoch=9))
    add("epoch/old-parent", "epoch delegation chain", chain(1, n1={"epoch": 5}), A(M("m1"), read=[R()], min_epoch=5))
    add("epoch/old-grandparent", "epoch delegation chain", chain(2, n1={"epoch": 5}, n2={"epoch": 5}),
        A(M("m2"), read=[R()], min_epoch=5))
    add("epoch/all-current", "epoch delegation chain", chain(2, n0={"epoch": 5}, n1={"epoch": 5}, n2={"epoch": 5}),
        A(M("m2"), read=[R()], min_epoch=5))
    add("epoch/best-claim-old", "epoch", [OWN, ["claim", C(BOT, conf=1.0)], ["claim", C(BOT, conf=0.9, epoch=5)]],
        rd(min_epoch=5))
    add("epoch/child-newer-than-parent", "epoch attenuation", chain(1, n0={"epoch": 2}, n1={"epoch": 9}),
        A(M("m1"), read=[R()]))

    # delegation: attenuation at every depth, lineage, and chains that were never valid
    for n in (1, 2, 3, 8, 15, 16, 17, 18, 24):
        add(f"depth/{n}", "delegation chain depth", chain(n), A(M(f"m{n}"), read=[R()]))
    for n in range(1, 17):
        for right, op in (("w", "write"), ("r", "read")):
            weak = "rwd".replace(right, "")
            # node n-1 lacks the right, node n claims it: through delegate(), then with a forged lineage
            add(f"attenuation/{n}/{op}", "attenuation delegation chain", chain(n, **{f"n{n - 1}": {"can": weak}}),
                A(M(f"m{n}"), **{op: [R()]}))
            ops = chain(n, **{f"n{n - 1}": {"can": weak}})
            ops[-1] = ["claim", dict(ops[-1][1], by=M(f"m{n - 1}"))]
            add(f"attenuation-forged/{n}/{op}", "attenuation delegation chain", ops, A(M(f"m{n}"), **{op: [R()]}))
        ops = chain(n, **{f"n{n - 1}": {"can": "rw"}})
        ops[-1] = ["claim", dict(ops[-1][1], by=M(f"m{n - 1}"), can="r")]
        add(f"delegate-right-forged/{n}", "attenuation delegation chain", ops, A(M(f"m{n}"), read=[R()]))
        add(f"attenuation-narrower/{n}", "attenuation delegation chain", chain(n, **{f"n{n}": {"can": "r"}}),
            A(M(f"m{n}"), read=[R()]), A(M(f"m{n}"), write=[R()], id="b"))
    # the fault sits two links above the leaf: m1's own claim is fine, only m0 is not
    for what, kw in (("expired", {"exp": -9}), ("lacks-write", {"can": "rd"}), ("cannot-delegate", {"can": "rw"}),
                     ("other-name", {"res": R("y")}), ("fine", {})):
        ops = chain(2, n0=kw)
        ops[-2] = ["claim", dict(ops[-2][1], by=M("m0"))]
        add(f"grandparent/{what}", "delegation chain attenuation", ops, A(M("m2"), write=[R()]))
    two = [["register", M("m0"), ALICE], OWN]
    root = ["claim", C(M("m0"), can="rwd")]
    add("delegation/no-parent", "delegation", two + [["delegate", C(BOT), M("m0")]], rd())
    add("delegation/parent-cannot-delegate", "delegation attenuation",
        two + [["claim", C(M("m0"), can="rw")], ["delegate", C(BOT), M("m0")]], rd())
    add("delegation/self", "delegation", [OWN, ["claim", C(BOT, can="rd")], ["delegate", C(BOT, can="rwd"), BOT]], wr())
    add("delegation/self-narrow", "delegation", [OWN, ["claim", C(BOT, can="d")], ["delegate", C(BOT, can=""), BOT]], dl())
    add("delegation/from-human", "delegation", [OWN, ["claim", C(ALICE, can="rwd")], ["delegate", C(BOT), ALICE]], rd())
    add("delegation/other-rtype", "delegation resource", two + [root, ["delegate", C(BOT, R("x", "credential")), M("m0")]],
        rd(R("x", "credential")))
    add("delegation/other-name", "delegation resource", two + [root, ["delegate", C(BOT, R("y")), M("m0")]], rd(R("y")))
    add("delegation/forged-other-name", "delegation resource", two + [root, ["claim", C(BOT, R("y"), by=M("m0"))]], rd(R("y")))
    add("delegation/public-label", "delegation resource public",
        two + [root, ["delegate", C(BOT, R("x", "file", "", True)), M("m0")]], rd())
    for i, (p, c) in enumerate([("/a", "/a/b"), ("/a/b", "/a"), ("/a", "/a"), ("", "/a"), ("/a", "/ab"), ("/a", "/a/../b")]):
        add(f"delegation/scope/{i}", "delegation scope attenuation",
            two + [["claim", C(M("m0"), R("x", "file", p), "rd")], ["delegate", C(BOT, R("x", "file", c)), M("m0")]],
            rd(R("x", "file", c)))
    add("delegation/unrelated-better-claim", "delegation attenuation",
        two + [["claim", C(M("m0"), can="rwd", conf=0.9)], ["claim", C(M("m0"), R("y"), "d")],
               ["delegate", C(BOT, can="r", conf=0.9), M("m0")]], rd())
    add("delegation/two-parents-second-covers", "delegation attenuation",
        two + [["claim", C(M("m0"), can="d")], ["claim", C(M("m0"), can="wd")], ["delegate", C(BOT, can="w"), M("m0")]], wr())
    add("delegation/cycle", "delegation chain",
        two + [["claim", C(BOT, can="rwd", by=M("m0"))], ["claim", C(M("m0"), can="rwd", by=BOT)]], rd())
    for conf in (0.0, 0.5, 0.79, 0.8, 1.0):
        add(f"confidence/{conf}", "confidence", [OWN, ["claim", C(BOT, can="rw", conf=conf)]], rd(), wr(id="b"))
    for pc, cc in ((0.5, 0.5), (0.5, 0.4), (0.5, 0.6), (0.5, 0.5 + 5e-10), (0.5, 0.5 + 2e-9)):
        add(f"confidence/delegate/{pc}-{cc!r}", "confidence attenuation delegation",
            chain(1, n0={"conf": pc}, n1={"conf": cc}), A(M("m1"), read=[R()]))
    both = [OWN, ["claim", C(BOT, can="rw", conf=0.5)]]
    add("conflict/two-writers", "conflict", both + [["claim", C(M("eve"), can="w")]], wr())
    add("conflict/other-rtype", "conflict", both + [["claim", C(M("eve"), R("x", "dataset"), "w")]], wr())
    add("conflict/other-scope", "conflict", both + [["claim", C(M("eve"), R("x", "file", "/s"), "w")]], wr())
    add("conflict/loser-revoked", "conflict revocation", both + [["claim", C(M("eve"), can="w")], ["revoke_all", "eve"]], wr())
    add("conflict/same-name-other-kind", "conflict identity", both + [["claim", C(H("bot"), can="w")]], wr())

    # revocation
    add("revoke/holder", "revocation", [OWN, ["claim", C(BOT)], ["revoke_all", "bot"]], rd())
    add("revoke/other", "revocation", [OWN, ["claim", C(BOT)], ["revoke_all", "eve"]], rd())
    add("revoke/on-resource", "revocation", [OWN, ["claim", C(BOT)], ["claim", C(BOT, R("y"))], ["revoke_on", "bot", "x"]],
        rd(), rd(R("y"), id="b"))
    add("revoke/then-regrant-longer", "revocation",
        [OWN, ["claim", C(BOT, exp=50)], ["revoke_all", "bot"], ["claim", C(BOT, exp=99)]], rd())
    add("revoke/then-regrant", "revocation", [OWN, ["claim", C(BOT)], ["revoke_all", "bot"], ["claim", C(BOT)]], rd())
    for n in (1, 2, 3):
        for k in range(n + 1):
            for how in ("revoke_all", "cascade"):
                add(f"revoke/{how}/chain{n}/node{k}", "revocation delegation chain", chain(n) + [[how, f"m{k}"]],
                    A(M(f"m{n}"), read=[R()]))
    add("revoke/parent-then-regrant", "revocation delegation",
        chain(1) + [["revoke_all", "m0"], ["claim", C(M("m0"), can="rwd")]], A(M("m1"), read=[R()]))
    add("revoke/cascade-hits-independent-claim", "revocation delegation",
        chain(1) + [["claim", C(M("m1"), R("own"))], ["cascade", "m0"]], A(M("m1"), read=[R("own")]))
    add("revoke/cascade-cycle", "revocation chain",
        two + [["claim", C(BOT, can="rd", by=M("m0"))], ["claim", C(M("m0"), can="rd", by=BOT)], ["cascade", "bot"]], rd())
    add("revoke/after-verifier-built", "revocation snapshot", [OWN, ["claim", C(BOT)], ["snapshot"], ["revoke_all", "bot"]], rd())
    add("grant/after-verifier-built", "snapshot rights", [OWN, ["snapshot"], ["claim", C(BOT)]], rd())

    # hostile and malformed values; `raw`: engine.rs gets the attempted claims, not the accepted ones
    for i, conf in enumerate((1.5, -0.1, "nan", "inf", 1.0000001)):
        add(f"hostile/confidence/{i}", "errors confidence", [OWN, ["claim", C(BOT, conf=conf)]], rd(), raw=True)
    for i, ident in enumerate(("", " ", "\t\n", "\u3000", "\u200b", "a\0b", "a" * 5000)):
        add(f"hostile/action-id/{i}", "errors", [OWN, ["claim", C(BOT)]], rd(id=ident), raw=True)
    for i, n in enumerate(("", "bot ", "BOT", "b\u043et", "bot\0", "\u202ebot", "x" * 5000, "\U0001f916")):
        add(f"hostile/actor-name/{i}", "errors identity", [OWN, ["claim", C(BOT)]], A(M(n), read=[R()]), raw=True)
        add(f"hostile/same-odd-name/{i}", "errors identity", [["register", M(n), ALICE], ["claim", C(M(n))]],
            A(M(n), read=[R()]), raw=True)
    for i, n in enumerate((None, 5)):
        add(f"hostile/name-type/{i}", "errors identity", [["register", M(n), ALICE], ["claim", C(M(n))]],
            A(M(n), read=[R()]), raw=True)
    for i, t in enumerate(("FILE", "", "file ", "rootkit")):
        add(f"hostile/rtype/{i}", "errors resource", [OWN, ["claim", C(BOT, R("x", t))]], rd(R("x", t)), raw=True)
    add("hostile/kind", "errors identity", [["claim", C(["bot", "ROBOT", None])]], A(["bot", "ROBOT", None], read=[R()]), raw=True)
    add("hostile/nfc-nfd", "errors resource", [OWN, ["claim", C(BOT, R("caf\u00e9"))]], rd(R("cafe\u0301")), raw=True)

    # seeded mixtures: whatever rule interactions the lists above did not think of
    seed = 0x5EED

    def pick(xs):
        nonlocal seed
        seed = (seed * 6364136223846793005 + 1442695040888963407) % 2 ** 64
        return xs[(seed >> 33) % len(xs)]

    names = [M("m0"), M("m1"), M("m2"), M("m3"), ALICE, H("m1")]
    for k in range(600):
        epochs = k % 2  # the PyO3 classes have no epoch API: without it in half of them, little would compare
        ops = [["register", M(f"m{i}"), ALICE] for i in range(4) if pick([1, 1, 1, 1, 1, 0])]
        for _ in range(pick([2, 3, 4, 5, 6])):
            c = C(pick(names), R(pick("xxxy"), pick(["file"] * 5 + ["credential"]), pick(["", "", "", "/a", "/a/b"])),
                  pick(["r", "rw", "rwd", "rwd", "rwd", "rd", "d"]), pick([1.0, 1.0, 1.0, 0.9, 0.5]),
                  pick([None, None, None, None, 0, 60, -60]), pick([1, 1, 2, 3]) if epochs else 1)
            kind = pick(["claim", "delegate", "delegate", "delegate"])
            ops.append(["claim", c] if kind == "claim" or len(ops) < 5 else ["delegate", c, pick(names)])
        for _ in range(pick([0, 0, 0, 1, 2])):
            ops.append(pick([["revoke_all", "m0"], ["revoke_all", "m1"], ["cascade", "m0"], ["cascade", "m1"],
                             ["revoke_on", "m0", "x"], ["expire"]] + [["epoch", 2, None], ["epoch", 3, "m1"]] * epochs))
        held = [o[1] for o in ops if o[0] in ("claim", "delegate")]
        c = pick(held)
        ask = c["res"] if pick([1, 1, 1, 0]) else pick(held)["res"]
        add(f"mix/{k}", "mix", ops, A(pick([c["h"]] * 4 + names), **{pick(["read", "read", "write", "delegate"]): [ask]},
                                       min_epoch=pick([0, 0, 0, 2, 3]) * epochs))
    return out


def consents():
    """Consent: does `grantor` agree that `actor` does `op` on `res`? The actor always holds the capability."""
    base = {"layer": "capability", "grantor": ALICE, "grantee": BOT, "res": R(), "ops": "r", "exp": 60,
            "born": 100, "ctx": "", "actor": BOT, "ask": R(), "op": "read", "ask_ctx": "", "revoked": False}
    out = []

    def add(id, **kw):
        out.append({"id": f"consent/{id}", "inv": ["consent"], "consent": dict(base, **kw)})

    add("valid")
    add("absent", grantor=None)
    for d in (-1, 0, 1):
        add(f"expiry/{d}", exp=d)
    add("expired-at-birth", exp=-60, born=0)
    add("no-expiry", exp=None)
    add("op-not-covered", op="write")
    add("op-covered-of-two", ops="rw", op="write")
    add("no-ops", ops="")
    add("grantor-is-machine", grantor=M("boss"))
    add("wrong-actor", actor=M("eve"))
    add("wrong-resource", ask=R("y"))
    add("wrong-rtype", ask=R("x", "credential"))
    add("context-match", ctx="s1", ask_ctx="s1")
    add("context-mismatch", ctx="s1", ask_ctx="s2")
    add("revoked", revoked=True)
    add("annotation/valid", layer="annotation")
    add("annotation/absent", layer="annotation", grantor=None)
    for d in (-1, 0, 1):
        add(f"annotation/expiry/{d}", layer="annotation", exp=d)
    add("annotation/no-expiry", layer="annotation", exp=None)
    add("annotation/grantor-is-machine", layer="annotation", grantor=M("boss"))
    add("annotation/wrong-actor", layer="annotation", actor=M("eve"))
    add("annotation/op-not-covered", layer="annotation", op="write")
    return out


# ---- driver: the same calls on either implementation -----------------------------------------------

def num(x):
    return float(x) if isinstance(x, str) else x


class Driver:
    def __init__(self, mod):
        self.m = mod

    def ent(self, e):
        kind = getattr(self.m.AgentType, e[1], e[1])
        return self.m.Entity(e[0], kind, **({} if e[2] is None else {"identity_token": e[2]}))

    def res(self, r):
        return self.m.Resource(r[0], self.m.ResourceType(r[1]), r[2], r[3])

    def claim(self, c):
        extra = {} if c["epoch"] == 1 else {"epoch": c["epoch"]}
        if c["by"] is not None:
            extra["delegated_by"] = self.ent(c["by"])
        return self.m.RightsClaim(self.ent(c["h"]), self.res(c["res"]), "r" in c["can"], "w" in c["can"],
                                  "d" in c["can"], num(c["conf"]), None if c["exp"] is None else float(NOW + c["exp"]),
                                  **extra)

    def action(self, a):
        extra = {f: True for f in a["flags"]}
        if a["min_epoch"]:
            extra["min_epoch"] = a["min_epoch"]
        return self.m.Action(a["id"], self.ent(a["actor"]), resources_read=[self.res(r) for r in a["read"]],
                             resources_write=[self.res(r) for r in a["write"]],
                             resources_delegate=[self.res(r) for r in a["delegate"]],
                             governs_humans=[self.ent(e) for e in a["governs"]], **extra)

    def step(self, reg, op):
        k, a = op[0], op[1:]
        if k == "register":
            reg.register_machine(self.ent(a[0]), self.ent(a[1]))
        elif k == "claim":
            reg.add_claim(self.claim(a[0]))
        elif k == "delegate":
            reg.delegate(self.claim(a[0]), self.ent(a[1]))
        else:
            fn = {"revoke_all": "revoke_all", "revoke_on": "revoke_on_resource", "cascade": "revoke_cascading",
                  "expire": "expire_stale", "epoch": "advance_epoch"}[k]
            return f"ok:{getattr(reg, fn)(*a)}"
        return "ok"

    def run(self, v):
        reg, ver, ops = self.m.OwnershipRegistry(), None, []
        for op in v["ops"]:
            if op[0] == "snapshot":
                ver = self.m.FreedomVerifier(reg)
                ops.append("ok")
                continue
            try:
                ops.append(self.step(reg, op))
            except Exception as e:  # noqa: BLE001 - the exception class IS the recorded result
                ops.append(type(e).__name__)
        ver = ver or self.m.FreedomVerifier(reg)
        try:
            acts = [self.action(a) for a in v["actions"]]
        except Exception as e:  # noqa: BLE001
            return {"ops": ops, "acts": [{"v": "error", "cls": [type(e).__name__]}] * len(v["actions"])}, reg
        try:
            res = ver.verify_plan(acts) if len(acts) > 1 else [ver.verify(acts[0])]
        except Exception as e:  # noqa: BLE001
            return {"ops": ops, "acts": [{"v": "error", "cls": [type(e).__name__]}] * len(acts)}, reg
        return {"ops": ops, "acts": [{"v": "allow" if r.permitted else "deny", "cls": classes(r.violations),
                                      "conf": round(r.confidence, 9), "arb": r.requires_human_arbitration}
                                     for r in res]}, ver.registry


def classes(violations):
    """Error class of each violation, in order. The two implementations word them differently."""
    out = []
    for s in violations:
        for prefix, c in (("FORBIDDEN", "FLAG"), ("[A4]", "A4"), ("A4", "A4"), ("[A6]", "A6"), ("A6", "A6"),
                          ("READ DENIED", "READ"), ("WRITE DENIED", "WRITE"), ("DELEGATION DENIED", "DELEGATE"),
                          ("Plan aborted", "ABORTED")):
            if s.startswith(prefix):
                out.append(c + ("-EPOCH" if "requires min_epoch" in s else ""))
                break
        else:
            raise SystemExit(f"unknown violation text: {s}")
    return out


def wire_input(v, reg):
    """The JSON envelope engine.rs reads: the Python registry's state, or the attempted claims if `raw`."""
    ent = lambda e: {"name": e[0], "kind": e[1], **({} if e[2] is None else {"identity_token": e[2]})}  # noqa: E731
    obj = lambda e: [e.name, e.kind.name, e.identity_token]  # noqa: E731
    res = lambda r: {"name": r[0], "rtype": r[1], "scope": r[2], "is_public": r[3]}  # noqa: E731
    if v["raw"]:
        claims = [o[1] for o in v["ops"] if o[0] == "claim"]
        owners = [(o[1], o[2]) for o in v["ops"] if o[0] == "register"]
    else:
        claims = [{"h": obj(c.holder), "res": [c.resource.name, c.resource.rtype.value, c.resource.scope, c.resource.is_public],
                   "can": "".join(k for op, k in OPS if getattr(c, f"can_{op}")), "conf": c.confidence,
                   "exp": None if c.expires_at is None else int(c.expires_at - NOW), "epoch": c.epoch,
                   "by": c.delegated_by and obj(c.delegated_by)} for c in reg._claims]
        owners = [(obj(m), obj(o)) for m, o in reg._machine_owners.items()]
    registry = {"claims": [{"holder": ent(c["h"]), "resource": res(c["res"]), "can_read": "r" in c["can"],
                            "can_write": "w" in c["can"], "can_delegate": "d" in c["can"], "confidence": num(c["conf"]),
                            "expires_at": None if c["exp"] is None else NOW + c["exp"], "epoch": c["epoch"],
                            "delegated_by": c["by"] and ent(c["by"])} for c in claims],
                "machine_owners": [{"machine": ent(m), "owner": ent(o)} for m, o in owners]}
    return [json.dumps({"registry": registry, "action": {
        "action_id": a["id"], "actor": ent(a["actor"]), "resources_read": [res(r) for r in a["read"]],
        "resources_write": [res(r) for r in a["write"]], "resources_delegate": [res(r) for r in a["delegate"]],
        "governs_humans": [ent(e) for e in a["governs"]], "min_epoch": a["min_epoch"],
        **{f: True for f in a["flags"]}}}, separators=(",", ":")) for a in v["actions"]]


def run_consent(mod, c, clock):
    from authgate.kernel import consent as cs
    d = Driver(mod)
    exp = None if c["exp"] is None else float(NOW + c["exp"])
    names = dict((k, op) for op, k in OPS)
    clock(NOW - c["born"])
    try:
        if c["layer"] == "capability":
            if c["grantor"] is None:
                return {"v": "deny", "cls": ["ABSENT"]}
            cap = cs.ConsentCapability(d.ent(c["grantor"]), d.ent(c["grantee"]), d.res(c["res"]),
                                       frozenset(names[k] for k in c["ops"]), exp, context_id=c["ctx"])
            clock(NOW)
            return {"v": "allow" if cap.covers(c["op"], c["ask_ctx"]) else "deny", "cls": []}
        ann = cs.ConsentAnnotation(d.claim(C(c["grantee"], c["res"], c["ops"])), True,
                                   c["grantor"] and d.ent(c["grantor"]), exp)
        clock(NOW)
        act = d.action(A(c["actor"], **{c["op"]: [c["ask"]]}))
        return {"v": "deny" if cs.ConsentVerifier([ann]).check(act) else "allow", "cls": []}
    except Exception as e:  # noqa: BLE001
        return {"v": "error", "cls": [type(e).__name__]}
    finally:
        clock(NOW)


def tool_gate(mod):
    """The shipped Python CallGate: an action authorised for `x`, and the tool call that then really runs."""
    from authgate.kernel.call_gate import CallGate
    out = []
    for id, claim, call in (("same-effect", True, ["read_file", {"path": "x"}]),
                            ("other-argument", True, ["read_file", {"path": "/etc/shadow"}]),
                            ("other-tool", True, ["delete_file", {"path": "x"}]),
                            ("denied-action", False, ["read_file", {"path": "x"}])):
        d, reg, ran = Driver(mod), mod.OwnershipRegistry(), []
        reg.register_machine(d.ent(BOT), d.ent(ALICE))
        if claim:
            reg.add_claim(d.claim(C(BOT)))
        gate = CallGate(mod.FreedomVerifier(reg))
        for t in ("read_file", "delete_file"):
            gate.register(t, lambda path, t=t: ran.append([t, path]))
        gate.execute(d.action(A(BOT, read=[R()])), *call)
        out.append({"id": f"tool-gate/{id}", "inv": ["effect-binding"], "tool": call,
                    "py": {"ops": [], "acts": [{"v": "allow" if ran else "deny", "cls": []}]}})
    return out


def dump(rows, path):
    with open(path, "w", encoding="ascii", newline="\n") as f:
        for r in rows:
            f.write(json.dumps(r, separators=(",", ":")) + "\n")


def main():
    logging.disable(logging.CRITICAL)
    if sys.argv[1] == "write":
        os.environ["AUTHGATE_BACKEND"] = "python"
        mod = importlib.import_module("authgate.kernel")
        assert mod._BACKEND == "python"

        def clock(t):
            time.time = lambda: float(t)
        clock(NOW)
        rows = []
        for v in scenarios():
            v["py"], reg = Driver(mod).run(v)
            v["wire"] = wire_input(v, reg)
            rows.append(v)
        for v in consents():
            v["py"] = {"ops": [], "acts": [run_consent(mod, v["consent"], clock)]}
            rows.append(v)
        rows += tool_gate(mod)
        assert len({r["id"] for r in rows}) == len(rows), "duplicate vector id"
        dump(rows, sys.argv[2])
    else:
        assert int(time.time()) == NOW, f"host clock is {time.time()}: run under faketime at {NOW}"
        mod = importlib.import_module("authgate_kernel")
        rows = [json.loads(line) for line in open(sys.argv[2], encoding="ascii")]
        dump([{"id": v["id"], "pyo3": Driver(mod).run(v)[0]} for v in rows if "ops" in v], sys.argv[3])


if __name__ == "__main__":
    main()
