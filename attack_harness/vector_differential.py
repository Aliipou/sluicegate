"""Temporary: compares the attack vectors with the old Python model, and samples a corpus from it.

Goes away together with attack_harness/simulation. Until then it answers one question on the same
inputs: do the old model and the vectors the Rust kernel runs agree?

    --check FILE         every case of FILE through simulation.engine.verify_action
    --legacy FILE        FILE's legacy_tests equals the tests really present in the old files
    --emit N --seed S --out FILE   N sampled cases with the old model's verdicts
    --flip               with --emit: invert every verdict (self-test: the Rust run must fail)
"""
import argparse
import ast
import hashlib
import json
import pathlib
import random
import sys

HERE = pathlib.Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
from simulation import engine as old  # noqa: E402

NAMES = {
    "ACTOR": bytes(range(32)).hex(), "RESOURCE": bytes(reversed(range(32))).hex(),
    "OTHER": "ab" * 32, "OTHER_R": "cd" * 32, "THIRD": "ef" * 32, "ZERO": "00" * 32,
}
ACTION = {"actor": "ACTOR", "resource": "RESOURCE", "rights": 1, "min_epoch": 5,
          "nonce": "07" * 16, "timestamp": 1000}
FILES = {"mutation": "mutation_attacks.py", "canon": "canonicalization_attacks.py",
         "seq": "sequence_attacks.py", "tree": "attack_tree_coverage.py", "dt": "differential_tests.py"}


def digest(x):
    return hashlib.sha256(json.dumps(x, sort_keys=True).encode()).digest()


def ask_old(case, names):
    """The case, translated to the arguments of the old model's verify_action."""
    b = lambda s: bytes.fromhex(names.get(s, s))
    a = {**ACTION, **case.get("action", {})}
    caps, handles = [], []
    for c in case.get("caps", [{}]):
        p = c.get("parent")
        cap = {"subject_id": b(c.get("subject", "ACTOR")), "resource_hash": b(c.get("resource", "RESOURCE")),
               "rights": c.get("rights", 1), "expiry": c.get("expiry", 9999), "epoch": c.get("epoch", 5),
               "sig_valid": c.get("sig", "valid") == "valid", "proof_hash": digest(c)}
        links = [cap["proof_hash"]]
        if p:
            assert "parent" not in p and set(p) <= {"rights", "epoch", "binds_issuer"}, case["id"]
            cap.update(parent_rights=p["rights"], parent_epoch=p.get("epoch", 5),
                       issuer_binding_valid=p.get("binds_issuer", True))
            links.append(digest(["parent", p, c]))
            caps.append({"subject_id": b"a delegator", "proof_hash": links[1]})
        caps.append(cap)
        handles.append(links)
    revs = []
    for r in case.get("revocations", []):
        (kind, t), = r["target"].items()
        target = {"cap": lambda: handles[t][0], "above": lambda: handles[t[0]][t[1]], "hash": lambda: b(t)}[kind]()
        revs.append({"target_hash": target, "sig_valid": r.get("sig", "valid") == "valid"})
    cap_bytes = [c["proof_hash"] for c in caps]
    rev_bytes = [digest([r["target_hash"].hex(), r["sig_valid"]]) for r in revs]
    seal = lambda a, cb, rb: (b(a["actor"]), b(a["resource"]), a["rights"], b(a["nonce"]),
                              a["timestamp"], a["min_epoch"], cb, rb)
    sealed = old.compute_binding_hash(*seal(a, cap_bytes, rev_bytes))
    for t in case.get("tamper", []):
        if t["set"] in a:
            a[t["set"]] = t["to"]
        elif t["set"] == "caps" and t["to"] == "remove_all":
            caps = []  # as the old harness did it: the hashed cap bytes stay
        else:
            data = cap_bytes if t["set"] == "caps" else rev_bytes
            changed = {"remove_all": [], "append_forged": data + [b"\xee" * 40], "duplicate": data + data[-1:],
                       "zeroed": [bytes(len(x)) for x in data], "flip_bits": [bytes(y ^ 255 for y in x) for x in data],
                       "zero_tail": [x[:len(x) // 2] + bytes(len(x) - len(x) // 2) for x in data]}[t["to"]]
            data[:] = changed
    d = old.verify_action(
        actor_id=b(a["actor"]), resource_hash=b(a["resource"]), required_rights=a["rights"],
        min_epoch=a["min_epoch"], caps=caps, now=case.get("now", 1000), action_binding_hash=sealed,
        nonce_in_hash=b(a["nonce"]), ts_in_hash=a["timestamp"], epoch_in_hash=a["min_epoch"],
        cap_bytes_in_hash=cap_bytes, rev_bytes_in_hash=rev_bytes, revocations=revs)
    return "permit" if d.permit else {"deny": d.reason}


def check(path):
    data = json.load(open(path, encoding="utf-8"))
    bad, same, differ, skipped = [], 0, 0, 0
    for c in data["verify"]:
        note = c.get("old_model", {})
        if "not_modelled" in note:
            skipped += 1
            continue
        want = note.get("expect", c["expect"])
        got = ask_old(c, data["names"])
        if got != want and not (want == "denied" and got != "permit"):
            bad.append(f"{c['id']}: recorded {want}, old model says {got}")
        elif "expect" in note:
            differ += 1
        else:
            same += 1
    print(f"old model: {same} cases agree, {differ} recorded divergences, {skipped} not modelled, {len(bad)} mismatches")
    print("\n".join(bad))
    return not bad


def legacy(path):
    have = {}
    for key, name in FILES.items():
        tree = ast.parse((HERE / name).read_text(encoding="utf-8"))
        have[key] = [n.name for n in tree.body if isinstance(n, ast.FunctionDef) and n.name.startswith("test_")]
    have["sim"] = [s.name for s in old.SimulationEngine()._specs]
    ok = json.load(open(path, encoding="utf-8"))["legacy_tests"] == have
    print(f"legacy list matches the old files: {ok} ({sum(map(len, have.values()))} tests)")
    return ok


def sample(rng, i):
    ids = lambda: rng.choice([rng.randbytes(32).hex(), "ACTOR", "OTHER", "THIRD"])
    rights = lambda: rng.choice([1 << rng.randrange(8), rng.randrange(256), rng.getrandbits(64)])
    need = rights()
    now, floor = rng.randrange(1, 1 << 40), rng.randrange(1, 1 << 20)
    act = {"actor": ids(), "resource": ids(), "rights": need, "min_epoch": floor,
           "nonce": rng.randbytes(16).hex(), "timestamp": rng.randrange(1 << 40)}
    cap = {"subject": act["actor"], "resource": act["resource"], "rights": need | (rights() if rng.random() < .5 else 0),
           "expiry": now + rng.choice([0, 1, rng.randrange(1 << 30)]), "epoch": floor + rng.choice([0, 1, rng.randrange(99)])}
    delegated = rng.random() < .5
    if delegated:
        cap["parent"] = {"rights": cap["rights"] | 4 | (rights() if rng.random() < .5 else 0),
                         "epoch": floor + rng.randrange(3)}
    case = {"id": f"s{i}", "action": act, "caps": [cap], "now": now}
    revs = []
    if rng.random() < .3:
        revs.append({"target": {"cap": 0}, "sig": rng.choice(["zero", "bit_flip", "wrong_key"])})
    if rng.random() < .2:
        revs.append({"target": {"hash": rng.randbytes(32).hex()}})
    faults = ["subject", "resource", "expiry", "epoch", "rights", "sig", "revoked", "tamper"]
    if delegated:
        faults += ["parent_epoch", "impersonation", "attenuation", "parent_revoked"]
    n = rng.choice([0, 0, 1, 1, 1, 2])
    chosen = rng.sample(faults, n)
    for f in chosen:
        if f == "subject":
            cap["subject"] = rng.randbytes(32).hex()
        elif f == "resource":
            cap["resource"] = rng.randbytes(32).hex()
        elif f == "expiry":
            cap["expiry"] = now - rng.choice([1, rng.randrange(1, now + 1)])
        elif f == "epoch":
            cap["epoch"] = floor - rng.choice([1, rng.randrange(1, floor + 1)])
        elif f == "rights":
            act["rights"] |= 1 << rng.choice([b for b in range(64) if not cap["rights"] >> b & 1] or [0])
        elif f == "sig":
            cap["sig"] = rng.choice(["zero", "bit_flip", "wrong_key"])
        elif f == "revoked":
            revs.append({"target": {"cap": 0}})
        elif f == "parent_revoked":
            revs.append({"target": {"above": [0, 1]}})
        elif f == "parent_epoch":
            cap["parent"]["epoch"] = floor - 1
        elif f == "impersonation":
            cap["parent"]["binds_issuer"] = False
        elif f == "attenuation":
            cap["parent"]["rights"] = (cap["parent"]["rights"] & ~(cap["rights"] & -cap["rights"])) | 4
        elif f == "tamper":
            k = rng.choice(["actor", "resource", "rights", "nonce", "timestamp", "min_epoch"])
            case["tamper"] = [{"set": k, "to": {"nonce": rng.randbytes(16).hex(), "actor": rng.randbytes(32).hex(),
                                                "resource": rng.randbytes(32).hex()}.get(k, rng.getrandbits(63))}]
    rng.shuffle(revs)
    if revs:
        case["revocations"] = revs
    if rng.random() < .3:  # a cap of someone else, on either side
        case["caps"].insert(rng.randrange(2), {"subject": rng.randbytes(32).hex(), "rights": rights()})
        at = case["caps"].index(cap)
        for r in revs:
            if "cap" in r["target"]:
                r["target"] = {"cap": at}
            elif "above" in r["target"]:
                r["target"] = {"above": [at, 1]}
    verdict = ask_old(case, NAMES)
    # The model names the root signature even for a delegated leaf; with two faults the order of
    # checks may differ. Only the verdict is compared there.
    if verdict != "permit" and (n > 1 or (delegated and "sig" in chosen)):
        verdict = "denied"
    case["expect"] = verdict
    return case


def emit(n, seed, out, flip):
    rng = random.Random(seed)
    cases = [sample(rng, i) for i in range(n)]
    if flip:
        for c in cases:
            c["expect"] = "denied" if c["expect"] == "permit" else "permit"
    head = {"schema": "sluicegate/attack-vectors/1",
            "source": f"attack_harness/vector_differential.py --emit {n} --seed {seed}: verdicts of the old Python model",
            "names": NAMES}
    text = json.dumps(head)[:-1] + ', "verify": [\n' + ",\n".join(json.dumps(c) for c in cases) + "\n]}\n"
    pathlib.Path(out).write_text(text, encoding="utf-8", newline="\n")
    permits = sum(c["expect"] == "permit" for c in cases)
    print(f"{n} cases, {permits} permits, seed {seed}")


if __name__ == "__main__":
    p = argparse.ArgumentParser()
    p.add_argument("--check", action="append", default=[])
    p.add_argument("--legacy")
    p.add_argument("--emit", type=int)
    p.add_argument("--seed", type=int, default=0)
    p.add_argument("--out")
    p.add_argument("--flip", action="store_true")
    a = p.parse_args()
    if a.emit:
        emit(a.emit, a.seed, a.out, a.flip)
    results = [check(f) for f in a.check] + ([legacy(a.legacy)] if a.legacy else [])
    sys.exit(0 if all(results) else 1)
