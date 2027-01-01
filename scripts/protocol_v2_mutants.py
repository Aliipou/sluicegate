#!/usr/bin/env python3
"""Protocol v2 (owner decision D2) planted mutants. Each must make `cargo test --lib` FAIL with at least one failing
test (a compile error is NOT a kill). Kills count only if the unmutated tree passed first in the same run.

usage: python3 scripts/protocol_v2_mutants.py [cargo args...]   (run from the repo root; restores every file)
env:   CARGO (default "cargo"), e.g. CARGO="cargo +1.96.0-x86_64-pc-windows-gnu"
"""
import os
import re
import subprocess
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
KERNEL = os.path.join(ROOT, "authgate-kernel")
MUTANTS = [
    # (c) domain separation: the tag is no longer part of the signed / hashed bytes
    ("drop_domain_tag", "src/tcb/types.rs",
     "    b.push(version);\n    b.extend_from_slice(tag);\n",
     "    b.push(version);\n    let _ = tag;\n"),
    # (a) MB-F1: the epoch is taken from adapter-supplied data instead of the host's TrustedState
    ("adapter_min_epoch", "src/tcb/engine.rs",
     "    let min_epoch = trusted.min_epoch();\n",
     "    let min_epoch = action.capability_proofs.iter().map(|c| c.epoch).min().unwrap_or(0);\n"),
    # (b) the issuer is left out of the capability hash (SER-1 / MB-F3)
    ("omit_issuer", "src/tcb/types.rs",
     "        match &self.issuer {\n            IssuerRef::Root => b.push(0x00),\n            IssuerRef::Delegated { parent_hash } => {\n"
     "                b.push(0x01);\n                b.extend_from_slice(parent_hash);\n            }\n        }\n",
     ""),
    # version: old (v1) objects are no longer refused up front
    ("no_version_check", "src/tcb/engine.rs",
     "    if action.version != PROTOCOL_VERSION\n",
     "    if false && action.version != PROTOCOL_VERSION\n"),
    # D-27: a capability declaring another signature algorithm (the reserved v3 hybrid) is accepted
    ("accept_other_alg", "src/tcb/engine.rs",
     "action.capability_proofs.iter().any(|c| c.version != PROTOCOL_VERSION || c.sig_alg != SIG_ALG_ED25519)",
     "action.capability_proofs.iter().any(|c| c.version != PROTOCOL_VERSION)"),
    # D-27: the algorithm id is not part of the signed / hashed bytes
    ("drop_alg_from_signed_bytes", "src/tcb/types.rs",
     "    b.push(sig_alg);\n",
     "    let _ = sig_alg;\n"),
    # D-03: the inclusive expiry bound comes back (expiry == now accepted)
    ("expiry_inclusive", "src/tcb/engine.rs",
     "        if cap.expiry <= now {\n",
     "        if cap.expiry < now {\n"),
    # D-28: a child no longer has to narrow expiry / epoch
    ("d28_no_expiry_narrowing", "src/tcb/dag.rs",
     "            if current.expiry > parent.expiry {\n",
     "            if false && current.expiry > parent.expiry {\n"),
    ("d28_no_epoch_narrowing", "src/tcb/dag.rs",
     "            if current.epoch < parent.epoch {\n",
     "            if false && current.epoch < parent.epoch {\n"),
    # D-29 consent trust anchor (port of 1a9b9ee): each guard of consent_grantor_authorised removed in turn
    ("consent_no_anchor", "src/tcb/engine.rs",
     "            if !consent_grantor_authorised(c, action, root_key, min_epoch, now) {\n",
     "            if false && !consent_grantor_authorised(c, action, root_key, min_epoch, now) {\n"),
    ("consent_self_grant", "src/tcb/engine.rs",
     "    if c.grantor == action.actor_id {\n        return false;\n    }\n",
     ""),
    ("consent_no_grant_right", "src/tcb/engine.rs",
     "            && (g.rights & RIGHT_CONSENT_GRANT) != 0\n",
     ""),
    ("consent_more_than_held", "src/tcb/engine.rs",
     "            && (g.rights & c.rights) == c.rights\n",
     ""),
    ("consent_any_resource", "src/tcb/engine.rs",
     "            && g.resource_hash == c.resource_hash\n",
     ""),
    ("consent_unchained_authority", "src/tcb/engine.rs",
     "            && validate_chain(g, &action.capability_proofs, root_key, min_epoch, now).is_ok()\n",
     ""),
]


def run_tests(extra):
    cargo = os.environ.get("CARGO", "cargo").split()
    cmd = cargo + ["test", "--lib", "--no-default-features", "--locked"] + extra
    p = subprocess.run(cmd, cwd=KERNEL, capture_output=True, text=True, encoding="utf-8", errors="replace")
    out = p.stdout + p.stderr
    m = re.search(r"test result: \w+\. (\d+) passed; (\d+) failed", out)
    return p.returncode, (int(m.group(1)), int(m.group(2))) if m else None, out


def main():
    extra = sys.argv[1:]
    rc, res, out = run_tests(extra)
    print(f"base: exit {rc}, result {res}")
    if rc != 0 or not res or res[1] != 0:
        # name the failing tests and show their panics (stdout comes before stderr, so a plain tail would hide them)
        print("failing:", ", ".join(re.findall(r"^test (\S+) \.\.\. FAILED", out, flags=re.M)))
        i = out.find("failures:")
        print(out[i:i + 6000] if i >= 0 else out[-3000:])
        print("BASE FAILED: mutants not evaluated")
        return 1
    killed = 0
    for name, rel, frm, to in MUTANTS:
        path = os.path.join(KERNEL, rel)
        orig = open(path, encoding="utf-8", newline="").read()
        src = orig.replace("\r\n", "\n")
        if src.count(frm) != 1:
            print(f"{name}: pattern found {src.count(frm)} times (must be 1): INVALID")
            continue
        try:
            open(path, "w", encoding="utf-8", newline="\n").write(src.replace(frm, to))
            rc, res, out = run_tests(extra)
        finally:
            open(path, "w", encoding="utf-8", newline="").write(orig)
        failing = re.findall(r"^test (\S+) \.\.\. FAILED", out, flags=re.M)
        if rc != 0 and res and res[1] > 0:
            killed += 1
            print(f"KILLED   {name}: {res[1]} failed ({', '.join(failing[:6])})")
        else:
            print(f"SURVIVED/INVALID {name}: exit {rc}, result {res}")
            if not res:
                print(out[-2000:])
    print(f"killed {killed}/{len(MUTANTS)}")
    return 0 if killed == len(MUTANTS) else 1


if __name__ == "__main__":
    sys.exit(main())
