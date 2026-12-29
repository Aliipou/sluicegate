"""Apply each mutant to a COPY of the real dag.rs and run Verus on the harness. A mutant is KILLED only if
Verus reports a verification failure (`N verified, K errors` with K > 0), not a compile error."""
import os, re, subprocess, sys, shutil
HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.abspath(os.path.join(HERE, "..", ".."))
SRC = os.path.join(REPO, "authgate-kernel", "src", "tcb", "dag.rs")
OUT = os.environ.get("MUT_OUT", os.path.join(HERE, "mut"))
# env: VERUS, RUSTC (see run.sh). Each mutant gets its own crate root that mounts the mutated COPY of dag.rs.
MUTANTS = [
    ("no-expiry", "if current.expiry <= now {", "if false && current.expiry <= now {"),
    ("no-delegate-right", "if (parent.rights & RIGHT_DELEGATE) == 0 {", "if false && (parent.rights & RIGHT_DELEGATE) == 0 {"),
    ("d28-no-expiry-narrowing", "if current.expiry > parent.expiry {", "if false && current.expiry > parent.expiry {"),
    ("d28-no-epoch-narrowing", "if current.epoch < parent.epoch {", "if false && current.epoch < parent.epoch {"),
    ("weaken-subset", "if (current.rights & !parent.rights) != 0 {", "if (current.rights & !parent.rights & !1u64) != 0 {"),
    ("no-attenuation", "if (current.rights & !parent.rights) != 0 {", "if false && (current.rights & !parent.rights) != 0 {"),
    ("no-epoch", "if current.epoch < min_epoch {", "if false && current.epoch < min_epoch {"),
    ("no-resource", "if current.resource_hash != parent.resource_hash {", "if false && current.resource_hash != parent.resource_hash {"),
    ("no-binding", "if issuer_key_id(current) != parent.subject_id {", "if false && issuer_key_id(current) != parent.subject_id {"),
    ("depth-off-by-one", "if depth > MAX_CHAIN_DEPTH {", "if depth > MAX_CHAIN_DEPTH + 1 {"),
    ("no-content-hash", "if p.proof_hash == *parent_hash && content_hash_matches(p) {", "if p.proof_hash == *parent_hash {"),
    ("no_leaf_check", "if !content_hash_matches(leaf) {", "if false && !content_hash_matches(leaf) {"),
    ("expiry-boundary", "if current.expiry <= now {", "if current.expiry < now {"),
    ("proof-at-first", "    &all_proofs[i]\n", "    &all_proofs[0]\n"),  # D3: the one indexing site
]
src = open(SRC, encoding="utf-8").read()
names = sys.argv[1:] or [m[0] for m in MUTANTS]
env = dict(os.environ)
ok = True
for name, frm, to in MUTANTS:
    if name not in names: continue
    assert src.count(frm) == 1, (name, src.count(frm))
    d = os.path.join(OUT, name); os.makedirs(d, exist_ok=True)
    open(os.path.join(d, "dag.rs"), "w", encoding="utf-8", newline="\n").write(src.replace(frm, to))
    shutil.copy(os.path.join(os.path.dirname(SRC), "dag_spec.rs"), d)  # ghost module, mounted by dag.rs via #[path]
    shutil.copy(os.path.join(os.path.dirname(SRC), "chain_error.rs"), d)  # D3: ChainError text, mounted by dag.rs
    lib = open(os.path.join(HERE, "lib.rs"), encoding="utf-8").read()
    lib = lib.replace('#[path = "../../../authgate-kernel/src/tcb/dag.rs"]', '#[path = "%s"]' % os.path.join(d, "dag.rs").replace("\\", "/"))
    lib = lib.replace('#[path = "../../../authgate-kernel/src/tcb/types.rs"]', '#[path = "%s"]' % os.path.join(REPO, "authgate-kernel/src/tcb/types.rs").replace("\\", "/"))
    assert lib.count(d.replace("\\", "/")) == 1, "mutant root does not mount the mutated copy"
    open(os.path.join(d, "lib.rs"), "w", encoding="utf-8", newline="\n").write(lib)
    cmd = [os.environ.get("BASH_EXE") or shutil.which("bash") or "bash", os.path.join(HERE, "run.sh"), os.path.join(d, "lib.rs")]
    p = subprocess.run(cmd, capture_output=True, text=True, env=env)
    out = p.stdout + p.stderr
    open(os.path.join(d, "verus.log"), "w", encoding="utf-8").write(out)
    m = re.search(r"verification results:: (\d+) verified, (\d+) errors", out)
    errs = [l.strip() for l in out.splitlines() if l.startswith("error")][:3]
    if m and int(m.group(2)) > 0 and p.returncode != 0:
        print(f"KILLED   {name:18s} exit={p.returncode} '{m.group(0)}' first: {errs[0] if errs else ''}")
    else:
        ok = False
        print(f"SURVIVED/INVALID {name} exit={p.returncode} summary={m.group(0) if m else None} {errs}")
sys.exit(0 if ok else 1)
