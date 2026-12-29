"""Compare the recorded Python answers with the Rust answers and give every difference a tested cause.

  explain.py VECTORS RUST PYO3 REGISTER OUT_JSONL OUT_TABLE

`model` is one small decision procedure with named switches. With every switch off it must reproduce the
Python answer of EVERY vector; with a surface's switches on it must reproduce that Rust surface's answer of
EVERY vector. The cause of a difference is then the smallest set of switches that still gives the Rust
answer. An answer the model cannot reproduce, a cause missing from the register, or a register entry that
no vector shows any more makes this script fail.
"""
import copy
import json
import sys
from collections import Counter, defaultdict

SURFACE = {
    # engine::verify on the registry state, through its JSON wire form
    "engine": ["RTYPE", "HOLDER-KIND", "TOKEN", "EPOCH", "LINEAGE", "CONFLICT", "BLANK-ID", "PLAN",
               "CONF-RANGE", "RTYPE-ANY", "NAME-TYPE", "OWNER-KIND", "NONFINITE"],
    # the PyO3 classes: registry operations, then engine::verify
    "pyo3": ["RTYPE", "HOLDER-KIND", "LINEAGE", "CONFLICT", "BLANK-ID", "CONF-RANGE", "NAME-TYPE",
             "NO-TOKEN-API", "NO-EPOCH-API", "NO-LINEAGE-API", "RTYPE-MISSING", "DELEGATE-RESOURCE",
             "EPSILON", "CASCADE", "SNAPSHOT"],
    # tcb::CallGate on real signed chains
    "gate": ["RTYPE", "SCOPE", "PUBLIC", "NO-FLAGS", "NO-OWNER", "NO-DOMINION", "NO-CONFIDENCE", "CHAIN",
             "DEPTH", "SIGN-FREELY", "KEY-ID", "EPOCH-ANY", "BLANK-ID", "PLAN", "CASCADE", "SNAPSHOT",
             "SWEEP", "RTYPE-ANY", "KIND-ANY", "CONF-RANGE", "SAME-BYTES"],
}
MISSING_RTYPES = {"attention", "identity", "reputation", "behavioral_profile", "autonomous_capital",
                  "biological_telemetry", "digital_twin", "model_derivative"}
KNOWN_RTYPES = MISSING_RTYPES | {"file", "api_endpoint", "database_table", "network_endpoint", "compute_slot",
                                 "message_channel", "credential", "model_weights", "dataset", "memory_region"}


class Refused(Exception):
    pass


def scope_contains(parent, child):
    if ".." in parent.replace("\\", "/").split("/") or ".." in child.replace("\\", "/").split("/"):
        return False
    p = parent.rstrip("/")
    return not parent or child == p or child.startswith(p + "/")


class State:
    def __init__(self):
        self.claims, self.owners, self.tokens, self.conflicts = [], [], {}, []


class Model:
    def __init__(self, on):
        self.on = on
        self.s = State()

    # -- values
    def ent(self, e):
        if e[1] not in ("HUMAN", "MACHINE") and "KIND-ANY" not in self.on:
            raise Refused("TypeError")
        if "NO-TOKEN-API" in self.on and e[2] is not None:
            raise Refused("TypeError")
        if "NAME-TYPE" in self.on and not isinstance(e[0], str):
            raise Refused("TypeError")
        return tuple(e)

    def res(self, r):
        if "RTYPE-ANY" not in self.on and r[1] not in KNOWN_RTYPES:
            raise Refused("ValueError")
        if "RTYPE-MISSING" in self.on and r[1] in MISSING_RTYPES:
            raise Refused("ValueError")
        return tuple(r)

    def claim(self, c):
        by = c["by"] and self.ent(c["by"])
        h, res, conf = self.ent(c["h"]), self.res(c["res"]), float(c["conf"])
        if ("NO-EPOCH-API" in self.on and c["epoch"] != 1) or ("NO-LINEAGE-API" in self.on and by):
            raise Refused("TypeError")
        if not 0 <= conf <= 1 and "CONF-RANGE" not in self.on:
            raise Refused("ValueError")
        return {"h": h, "res": res, "can": set(c["can"]), "conf": conf, "exp": c["exp"], "epoch": c["epoch"],
                "by": by, "dead": False, "parent": None}

    def valid(self, c):
        return not c["dead"] and (c["exp"] is None or c["exp"] >= 0) and ("NO-CONFIDENCE" in self.on or c["conf"] > 0)

    # -- registry operations
    def enroll(self, e):
        if "SIGN-FREELY" not in self.on and self.s.tokens.setdefault(e[:2], e[2]) != e[2]:
            raise Refused("PermissionError")

    def store(self, c):
        live = [x for x in self.s.claims if not x["dead"]]
        for x in live:
            if x["res"] == c["res"] and x["h"] != c["h"] and "w" in x["can"] and "w" in c["can"] and self.valid(x):
                self.s.conflicts.append(c["res"])
                break
        if c["by"]:  # which of the delegator's grants a signed child would name as its parent
            held = [(i, x) for i, x in enumerate(self.s.claims) if x["h"] == c["by"]]
            rank = lambda i, x: (x["res"][:3] == c["res"][:3], not x["dead"], "d" in x["can"] and c["can"] <= x["can"],  # noqa: E731
                                 x["exp"] is None or x["exp"] >= 0, i)
            c["parent"] = max(held, key=lambda t: rank(*t))[0] if held else -1
        self.s.claims.append(c)

    def step(self, op):
        k, a, s = op[0], op[1:], self.s
        if k == "register":
            m, o = self.ent(a[0]), self.ent(a[1])
            if (m[1] != "MACHINE" or o[1] != "HUMAN") and "OWNER-KIND" not in self.on:
                raise Refused("TypeError")
            self.enroll(m)
            self.enroll(o)
            s.owners.append(m)
        elif k == "claim":
            c = self.claim(a[0])
            self.enroll(c["h"])
            self.store(c)
        elif k == "delegate":
            c, by = self.claim(a[0]), self.ent(a[1])
            if "SIGN-FREELY" not in self.on:
                res_eq = (lambda x: x == c["res"]) if "DELEGATE-RESOURCE" in self.on else (lambda x: x[0] == c["res"][0])
                held = [x for x in s.claims if x["h"][:2] == by[:2] and res_eq(x["res"]) and "d" in x["can"] and self.valid(x)]
                best = max(held, key=lambda x: x["conf"], default=None)
                slack = 1e-9 if "EPSILON" in self.on else 0
                if best is None or not c["can"] <= best["can"] or c["conf"] > best["conf"] + slack:
                    raise Refused("PermissionError")
            c["by"] = by
            self.store(c)
        elif k == "epoch":
            if "NO-EPOCH-API" in self.on:
                raise Refused("AttributeError")
            hit = [c for c in s.claims if not c["dead"] and (a[1] is None or c["h"][0] == a[1]) and c["epoch"] < a[0]]
            for c in hit:
                c["epoch"] = a[0]
            return f"ok:{len(hit)}"
        elif k == "expire":
            return self.kill(lambda c: "SWEEP" not in self.on and c["exp"] is not None and c["exp"] <= 0)
        elif k == "revoke_on":
            return self.kill(lambda c: c["h"][0] == a[0] and c["res"][0] == a[1])
        else:
            names = {a[0]}
            while k == "cascade" and "CASCADE" not in self.on:
                more = {c["h"][0] for c in s.claims if not c["dead"] and c["by"] and c["by"][0] in names} - names
                if not more:
                    break
                names |= more
            return self.kill(lambda c: c["h"][0] in names)
        return "ok"

    def kill(self, which):
        hit = [c for c in self.s.claims if not c["dead"] and which(c)]
        for c in hit:
            c["dead"] = True
        return f"ok:{len(hit)}"

    # -- decision
    def lineage(self, s, c):
        if "LINEAGE" in self.on or c["by"] is None:
            return True
        if c["by"] == c["h"]:
            return False
        held = [x for x in s.claims if x["h"] == c["by"] and "d" in x["can"] and self.valid(x)
                and scope_contains(x["res"][2], c["res"][2])]
        best = max(held, key=lambda x: x["conf"], default=None)
        return best is not None and c["can"] <= best["can"] and c["conf"] <= best["conf"]

    def content(self, s, c):
        """What a signed proof commits to; two grants with equal content are the same proof."""
        parent = self.content(s, s.claims[c["parent"]]) if c["by"] and c["parent"] >= 0 else None
        return (c["h"], c["res"][:3], frozenset(c["can"]), c["exp"], c["epoch"], c["by"], parent)

    def signed_chain(self, s, c, min_epoch):
        dead = {self.content(s, x) for x in s.claims if x["dead"]} if "SAME-BYTES" in self.on else ()
        while True:
            if not self.valid(c) or self.content(s, c) in dead or c["epoch"] < min_epoch:
                return False
            if c["by"] is None:
                return True
            if c["parent"] < 0:
                return False
            p = s.claims[c["parent"]]
            if p["res"][:3] != c["res"][:3] or not c["can"] <= p["can"] or "d" not in p["can"]:
                return False
            c = p

    def shallow(self, s, c):
        n = 1
        while c["by"] is not None and c["parent"] >= 0:
            c, n = s.claims[c["parent"]], n + 1
        return n <= 17

    def can_act(self, s, actor, res, right, min_epoch):
        if res[3] and right == "r" and "PUBLIC" not in self.on:
            return True, 1.0, ""
        if "KEY-ID" in self.on:
            who = lambda h: h == actor  # noqa: E731
        elif "TOKEN" not in self.on and s.tokens.get(actor[:2], actor[2]) != actor[2]:
            who = lambda h: False  # noqa: E731
        else:
            who = lambda h: h[0] == actor[0] and ("HOLDER-KIND" in self.on or h[1] == actor[1])  # noqa: E731
        ok = [c for c in s.claims if who(c["h"]) and c["res"][0] == res[0] and right in c["can"] and self.valid(c)
              and ("RTYPE" not in self.on or c["res"][1] == res[1]) and ("SCOPE" not in self.on or c["res"][2] == res[2])
              and ("DEPTH" not in self.on or self.shallow(s, c))
              and (self.signed_chain(s, c, min_epoch) if "CHAIN" in self.on else self.lineage(s, c))
              and ("EPOCH-ANY" not in self.on or c["epoch"] >= min_epoch)]
        best = max(ok, key=lambda c: c["conf"], default=None)
        if best is None:
            return False, 0.0, ""
        if best["epoch"] < min_epoch and "EPOCH" not in self.on:
            return False, 0.0, "-EPOCH"
        return True, best["conf"], ""

    def decide(self, s, a):
        cls, conf, arb, actor = [], 1.0, False, tuple(a["actor"])
        if "NO-FLAGS" not in self.on:
            cls += ["FLAG"] * len(a["flags"])
        if actor[1] == "MACHINE":
            if "NO-OWNER" not in self.on and not any(
                    m[0] == actor[0] and ("HOLDER-KIND" in self.on or m[1] == actor[1])
                    and ("TOKEN" in self.on or m[2] == actor[2]) for m in s.owners):
                cls.append("A4")
            if "NO-DOMINION" not in self.on:
                cls += ["A6"] * len(a["governs"])
        for op, right, name in (("read", "r", "READ"), ("write", "w", "WRITE"), ("delegate", "d", "DELEGATE")):
            for res in a[op]:
                ok, c, why = self.can_act(s, actor, res, right, a["min_epoch"])
                conf = min(conf, c)
                if not ok:
                    cls.append(name + why)
                elif right == "w" and c < 0.8:
                    if "CONFLICT" in self.on:
                        arb |= any(x["res"][:2] == tuple(res[:2]) and x["h"][0] != actor[0] and "w" in x["can"]
                                   and self.valid(x) for x in s.claims)
                    else:
                        arb |= tuple(res) in s.conflicts
        return {"v": "deny" if cls else "allow", "cls": cls, "conf": conf, "arb": arb}

    def run(self, v):
        n, ops, seen = len(v["actions"]), [], None
        error = lambda e: {"ops": ops, "acts": [{"v": "error", "cls": [str(e)]}] * n}  # noqa: E731
        if "NONFINITE" in self.on and any(o[0] == "claim" and isinstance(o[1]["conf"], str) for o in v["ops"]):
            return error("MALFORMED")
        for op in v["ops"]:
            if op[0] == "snapshot":
                seen = None if "SNAPSHOT" in self.on else copy.deepcopy(self.s)
                ops.append("ok")
                continue
            try:
                ops.append(self.step(op))
            except Refused as e:
                ops.append(str(e))
        try:
            for a in v["actions"]:
                self.ent(a["actor"])
                for r in a["read"] + a["write"] + a["delegate"]:
                    self.res(r)
                if not a["id"].strip() and "BLANK-ID" not in self.on:
                    raise Refused("ValueError")
                if "NO-EPOCH-API" in self.on and a["min_epoch"]:
                    raise Refused("TypeError")
        except Refused as e:
            return error(e)
        acts = []
        for a in v["actions"]:
            if "PLAN" not in self.on and any("FLAG" in x["cls"] or "ABORTED" in x["cls"] for x in acts):
                acts.append({"v": "deny", "cls": ["ABORTED"], "conf": 0.0, "arb": True})
            else:
                acts.append(self.decide(seen or self.s, a))
        return {"ops": ops, "acts": acts}


def consent_model(on, c):
    """Same idea for consent. `capability` is ConsentCapability.covers, `annotation` is ConsentVerifier.check."""
    who = tuple(c["actor"][:2]) == tuple(c["grantee"][:2])
    if c["layer"] == "annotation":
        if not who and "ABSENT-ALLOWS" not in on:
            return "allow"
        if c["ask"][:3] != c["res"][:3] or (not who):
            return "deny"
    if c["grantor"] is None:
        return "deny"
    if c["layer"] == "capability" and "NO-CHECK-AT-BIRTH" not in on:
        if c["grantor"][1] != "HUMAN" or c["exp"] is None or c["exp"] <= -c["born"] or not c["ops"]:
            return "error"
    if c["layer"] == "annotation" and c["grantor"][1] != "HUMAN" and "GRANTOR-KIND" not in on:
        return "deny"
    if "GRANTEE" in on and not who or "RESOURCE" in on and c["ask"][:3] != c["res"][:3]:
        return "deny"
    if c["exp"] is not None and (c["exp"] < 0 if "INCLUSIVE" in on else c["exp"] <= 0):
        return "deny"
    if (c["layer"] == "capability" or "RIGHTS" in on) and {"read": "r", "write": "w", "delegate": "d"}[c["op"]] not in c["ops"]:
        return "deny"
    if "CONTEXT" not in on and c["ctx"] and c["ctx"] != c["ask_ctx"]:
        return "deny"
    return "deny" if "REVOCABLE" in on and c["revoked"] else "allow"


CONSENT = ["ABSENT-ALLOWS", "NO-CHECK-AT-BIRTH", "GRANTOR-KIND", "GRANTEE", "RESOURCE", "INCLUSIVE", "RIGHTS",
           "CONTEXT", "REVOCABLE"]


def same(a, b, surface):
    if len(a["acts"]) != len(b["acts"]) or [x["v"] for x in a["acts"]] != [x["v"] for x in b["acts"]]:
        return False
    if surface == "gate":
        return True
    if surface == "pyo3" and a["ops"] != b["ops"]:
        return False
    return all(x["v"] == "error" or (x["cls"] == y["cls"] and abs(x["conf"] - y["conf"]) < 1e-8 and x["arb"] == y["arb"])
               for x, y in zip(a["acts"], b["acts"]))


def main():
    rows = lambda p: [json.loads(line) for line in open(p, encoding="ascii")]  # noqa: E731
    vectors, register = rows(sys.argv[1]), json.load(open(sys.argv[4], encoding="utf-8"))
    rust = {r["id"]: r for r in rows(sys.argv[2])}
    for r in rows(sys.argv[3]):
        rust[r["id"]]["pyo3"] = r["pyo3"]
    problems, out, used = [], [], defaultdict(list)
    table = defaultdict(Counter)
    for v in vectors:
        rec = {"id": v["id"]}
        surfaces = ["gate"] if "ops" not in v else ["engine", "pyo3", "gate"]
        for s in surfaces:
            got = rust[v["id"]][s]
            if "consent" in v:
                run = lambda on, v=v: {"acts": [{"v": consent_model(on, v["consent"])}]}  # noqa: E731
                every = CONSENT
            else:
                run = lambda on, v=v: Model(on).run(v)  # noqa: E731
                every = SURFACE[s]
            if got["acts"][0]["v"] == "n/a":
                cause = [got["acts"][0]["why"]]
                verdict = "not comparable"
            else:
                if not same(run(set()), v["py"], "gate" if s == "gate" else "pyo3"):
                    problems.append(f"{v['id']}: the model does not reproduce Python: {run(set())} != {v['py']}")
                if same(v["py"], got, s):
                    cause, verdict = [], "agree"
                else:
                    on = set(every)
                    if not same(run(on), got, s):
                        problems.append(f"{v['id']}/{s}: UNEXPLAINED python={v['py']} rust={got} model={run(on)}")
                    for x in every:
                        if same(run(on - {x}), got, s):
                            on.discard(x)
                    cause = [x for x in every if x in on]
                    pv, rv = [[x["v"] == "allow" for x in r["acts"]] for r in (v["py"], got)]
                    verdict = "same permit, other detail" if pv == rv else (
                        "RUST PERMITS, PYTHON REFUSES" if any(b and not a for a, b in zip(pv, rv)) else
                        "rust refuses, python permits")
            for x in cause:
                key = f"{s}:{'consent:' if 'consent' in v else ''}{x}"
                used[key].append(v["id"])
                if key not in register:
                    problems.append(f"{v['id']}/{s}: cause {key} is not in the register")
            table[s][verdict] += 1
            for i in v["inv"]:
                table[f"{s}/{i}"][verdict] += 1
            rec[s] = {"result": verdict, "cause": cause, "rust": got}
        out.append(rec)
    problems += [f"register entry {k} is shown by no vector" for k in register if k not in used]
    with open(sys.argv[5], "w", encoding="ascii", newline="\n") as f:
        for r in out:
            f.write(json.dumps(r, separators=(",", ":")) + "\n")
    cols = ["agree", "same permit, other detail", "rust refuses, python permits", "RUST PERMITS, PYTHON REFUSES",
            "not comparable"]
    with open(sys.argv[6], "w", encoding="utf-8", newline="\n") as f:
        f.write("| surface / invariant | vectors | " + " | ".join(cols) + " |\n|---|---|" + "---|" * len(cols) + "\n")
        for k in sorted(table, key=lambda k: (k.split("/")[0], "/" in k, k)):
            f.write(f"| {k} | {sum(table[k].values())} | " + " | ".join(str(table[k][c]) for c in cols) + " |\n")
        f.write("\n| cause | vectors | right side | why | see |\n|---|---|---|---|---|\n")
        for k, e in register.items():
            f.write(f"| {k} | {len(used[k])} | {e['right']} | {e['why']} | {e.get('see', '')} |\n")
        f.write("\n| invariant | vectors | Python allows | Python refuses |\n|---|---|---|---|\n")
        inv = defaultdict(Counter)
        for v in vectors:
            for i in v["inv"]:
                inv[i].update("a" if a["v"] == "allow" else "r" for a in v["py"]["acts"])
                inv[i]["n"] += 1
        for i, c in sorted(inv.items()):
            f.write(f"| {i} | {c['n']} | {c['a']} | {c['r']} |\n")
    print(open(sys.argv[6], encoding="utf-8").read())
    print("\n".join(problems[:60]))
    sys.exit(f"{len(problems)} problems" if problems else 0)


if __name__ == "__main__":
    main()
