"""Plant one bug at a time in the Rust and require the replay to fail. A bug the vectors miss fails CI.

Run from the repository root. Files are restored after every bug.
"""
import os
import re
import subprocess
import sys

K = "authgate-kernel/src/"
DAG, TCB, ENG, CON = K + "tcb/dag.rs", K + "tcb/engine.rs", K + "engine.rs", K + "tcb/consent.rs"
BUGS = [
    ("attenuation not checked", DAG, "if (current.rights & !parent.rights) != 0 {", "if false {"),
    ("delegate right not checked", DAG, "if (parent.rights & RIGHT_DELEGATE) == 0 {", "if false {"),
    ("chain expiry not checked", DAG, "if current.expiry < now {", "if false {"),
    ("chain expiry off by one", DAG, "if current.expiry < now {", "if current.expiry <= now {"),
    ("chain epoch not checked", DAG, "if current.epoch < min_epoch {", "if false {"),
    ("chain depth off by one", DAG, "if depth > MAX_CHAIN_DEPTH {", "if depth > MAX_CHAIN_DEPTH + 1 {"),
    ("chain resource not checked", DAG, "if current.resource_hash != parent.resource_hash {", "if false {"),
    ("leaf resource not checked", TCB, "if cap.resource_hash != action.resource_hash {", "if false {"),
    ("required rights not checked", TCB, "if (cap.rights & action.required_rights) != action.required_rights {", "if false {"),
    ("revocation ignored", TCB, "if any_cap_revoked(&action.capability_proofs, &action.revocation_proofs, root_key) {", "if false {"),
    ("consent not required", TCB, "if !has_valid_consent {", "if false {"),
    ("consent revocation ignored", TCB, "            !revoked\n", "            let _ = revoked; true\n"),
    ("consent grantee not checked", CON, "if c.grantee != actor_id {", "if false {"),
    ("consent resource not checked", CON, "if c.resource_hash != resource_hash {", "if false {"),
    ("consent expiry not checked", CON, "if c.expires_at != 0 && c.expires_at < now {", "if false {"),
    ("consent rights not checked", CON, "if (c.rights & required_rights) != required_rights {", "if false {"),
    ("v1 owner not required", ENG, "if !has_owner {", "if false {"),
    ("v1 one flag dropped", ENG, "(action.deceives,", "(false,"),
    ("v1 type not matched", ENG, "&& c.resource.rtype == resource.rtype\n", "\n"),
    ("v1 holder not matched", ENG, "c.holder.name == actor_name\n", "!actor_name.is_empty()\n"),
    ("v1 expiry ignored", ENG, "c.expires_at.is_none_or(|t| now_secs() <= t)", "true"),
    ("v1 write needs only read", ENG, "Operation::Write => c.can_write,", "Operation::Write => c.can_read,"),
    ("v1 dominion allowed", ENG, "for human in &action.governs_humans {", "for human in action.governs_humans.iter().skip(1) {"),
]


def test():
    p = subprocess.run(["cargo", "test", "--locked", "--no-default-features", "--test", "python_oracle_replay"],
                       cwd="authgate-kernel", capture_output=True, text=True, env={**os.environ, "RUSTFLAGS": "-Awarnings"})
    return p.returncode, p.stdout + p.stderr


code, log = test()
if code:
    sys.exit("the unmodified kernel must pass first:\n" + log[-3000:])
missed = []
for name, path, old, new in BUGS:
    src = open(path, encoding="utf-8", newline="").read()
    if src.count(old) != 1:
        sys.exit(f"{name}: expected exactly one match in {path}, found {src.count(old)}")
    try:
        with open(path, "w", encoding="utf-8", newline="") as f:
            f.write(src.replace(old, new))
        code, log = test()
    finally:
        with open(path, "w", encoding="utf-8", newline="") as f:
            f.write(src)
    n = re.search(r"(\d+) answers changed", log)
    print(f"{'caught' if n else 'MISSED':7} {name}: {n[1] if n else 0} answers changed", flush=True)
    if not n:
        missed.append(name)
        print(log[-1500:])
sys.exit(f"missed: {missed}" if missed else 0)
