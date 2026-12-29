#!/usr/bin/env python3
"""Generate the RefinedRust harness sources crate/src/tcb/{types,dag}.rs from the SHIPPED
authgate-kernel/src/tcb/{types,dag}.rs by INSERTING annotation lines only (status/REFINEDRUST_DAG.md).

Guarantees (checked here, exit 1 otherwise):
  * every anchor occurs exactly once in the shipped file;
  * every inserted line is a RefinedRust annotation: one or more `#[rr::..]` attributes, or a loop-invariant
    statement `let _ = #[rr::..].. #[rr::ignore] ||{};` (RefinedRust's syntax for invariants; it is ignored code);
  * deleting the inserted lines gives back the shipped file BYTE FOR BYTE.
So the proof is about the shipped code, not a hand copy.

Usage: annotate.py <repo root> [--mutant NAME]   (a mutant is applied to the shipped text BEFORE annotation)
"""
import os
import re
import sys

ALLOWED = re.compile(r"^\s*(?:(?:#\[rr::[^\n]*\]\s*)+|let _ = (?:#\[rr::[^\n]*?\]\s*)+\|\|\s*\{\s*\}\s*;)\s*$")

# (anchor line, exact match after stripping trailing whitespace; lines to insert BEFORE it, lines to insert AFTER it)
DAG = [
    ("pub(crate) fn content_hash(p: &CapabilityProof) -> [u8; 32] {", ["#[rr::only_spec]"], []),
    ("fn root_signature_ok(root_key: &VerifyingKey, p: &CapabilityProof) -> bool {", ["#[rr::only_spec]"], []),
    ("fn delegated_signature_check(p: &CapabilityProof) -> Result<(), ChainError> {", ["#[rr::only_spec]"], []),
    ("fn issuer_key_id(p: &CapabilityProof) -> [u8; 32] {", ["#[rr::only_spec]"], []),
    ("fn content_hash_matches(p: &CapabilityProof) -> bool {", ["#[rr::verify]"], []),
    # D3: the one bundle-indexing site. ASSUMED (std library): the pinned RefinedRust stdlib has Vec::len but no Vec
    # Index spec, so `&all_proofs[i]` is stated as a contract here; Verus and Aeneas verify its body.
    ("fn proof_at(all_proofs: &Vec<CapabilityProof>, i: usize) -> &CapabilityProof {", ["#[rr::only_spec]"], []),
    ("fn find_parent(all_proofs: &Vec<CapabilityProof>, parent_hash: &[u8; 32]) -> Option<usize> {", ["#[rr::verify]"], []),
    ("    while i < all_proofs.len() {", [], ['        let _ = #[rr::inv_vars("i")] #[rr::ignore] ||{};']),
    ("fn check_node(", ["#[rr::verify]"], []),
    ("pub fn validate_chain(", ["#[rr::verify]"], []),
    ("    loop {", [], ['        let _ = #[rr::inv_vars("next", "depth")] #[rr::ignore] ||{};']),
]
# types.rs: only the data types are used; every method (Vec/slices/serialisation) is skipped.
TYPES_FN = re.compile(r"^    pub fn [a-z_]+\(")

MUTANTS = {  # same five as the Aeneas track (verif-inputs/aeneas-real/mutate.sh)
    "no_expiry": ("if current.expiry <= now {", "if false && current.expiry <= now {"),
    "no_delegate": ("if (parent.rights & RIGHT_DELEGATE) == 0 {", "if false && (parent.rights & RIGHT_DELEGATE) == 0 {"),
    "flip_atten": ("if (current.rights & !parent.rights) != 0 {", "if (parent.rights & !current.rights) != 0 {"),
    "no_epoch": ("if current.epoch < min_epoch {", "if false && current.epoch < min_epoch {"),
    "no_leaf_check": ("if !content_hash_matches(leaf) {", "if false && !content_hash_matches(leaf) {"),
    "no_expiry_narrow": ("if current.expiry > parent.expiry {", "if false && current.expiry > parent.expiry {"),
    "no_epoch_narrow": ("if current.epoch < parent.epoch {", "if false && current.epoch < parent.epoch {"),
}


def insert(src, table, extra=None):
    lines = src.split("\n")
    out, inserted = [], []
    used = {a: 0 for a, _, _ in table}
    for l in lines:
        key = l.rstrip()
        before, after = [], []
        for a, b, af in table:
            if key == a:
                used[a] += 1
                before, after = b, af
        if extra:
            before = before + extra(key)
        for x in before:
            inserted.append(len(out)); out.append(x)
        out.append(l)
        for x in after:
            inserted.append(len(out)); out.append(x)
    bad = [a for a, n in used.items() if n != 1]
    if bad:
        sys.exit(f"anchor not found exactly once: {bad}")
    for i in inserted:
        if not ALLOWED.match(out[i]):
            sys.exit(f"inserted line is not an rr annotation: {out[i]!r}")
    back = [l for i, l in enumerate(out) if i not in set(inserted)]
    if "\n".join(back) != src:
        sys.exit("removing the inserted lines does not give back the shipped file")
    return "\n".join(out), len(inserted)


def main():
    root = sys.argv[1]
    mutant = sys.argv[sys.argv.index("--mutant") + 1] if "--mutant" in sys.argv else None
    tcb = os.path.join(root, "authgate-kernel", "src", "tcb")
    dst = os.path.join(os.path.dirname(os.path.abspath(__file__)), "crate", "src", "tcb")
    os.makedirs(dst, exist_ok=True)
    dag = open(os.path.join(tcb, "dag.rs"), encoding="utf-8", newline="").read().replace("\r\n", "\n")
    types = open(os.path.join(tcb, "types.rs"), encoding="utf-8", newline="").read().replace("\r\n", "\n")
    if mutant:
        f, t = MUTANTS[mutant]
        assert dag.count(f) == 1, (mutant, dag.count(f))
        dag = dag.replace(f, t)
    dag_out, nd = insert(dag, DAG)
    # D3: dag.rs mounts chain_error.rs (enum -> text, diagnostics only); every fn in it is skipped.
    cerr = open(os.path.join(tcb, "chain_error.rs"), encoding="utf-8", newline="").read().replace("\r\n", "\n")
    cerr_out, nc = insert(cerr, [], extra=lambda k: ["    #[rr::skip]"] if re.match(r"^    (pub const )?fn ", k) else [])
    open(os.path.join(dst, "chain_error.rs"), "w", encoding="utf-8", newline="\n").write(cerr_out)
    types_out, nt = insert(types, [], extra=lambda k: ["    #[rr::skip]"] if TYPES_FN.match(k) else [])
    open(os.path.join(dst, "dag.rs"), "w", encoding="utf-8", newline="\n").write(dag_out)
    open(os.path.join(dst, "types.rs"), "w", encoding="utf-8", newline="\n").write(types_out)
    print(f"annotated copies written (dag.rs +{nd} lines, types.rs +{nt} lines; insertion-only, round-trip exact)"
          + (f"; MUTANT {mutant}" if mutant else ""))


if __name__ == "__main__":
    main()
