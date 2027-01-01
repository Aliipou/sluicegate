#!/usr/bin/env python3
"""Self-test of scripts/tcb_exec_loc.py: executable lines cannot be hidden from the TCB LOC gate as "ghost".

Each case is a small Rust file. Checks per case:
  * the counted line total is the expected one;
  * every `exec_` function survives stripping (its line is counted);
  * stripped and original compile to the SAME MIR (rustc --emit=mir, positions masked);
  * unsupported positions of `#[cfg(verus_keep_ghost)]` are rejected (exit 2), not excluded.
Plus a negative control: deleting one exec function (what a broken counter would hide) DOES change the MIR, so the
CI MIR check (scripts/tcb_ghost_mir_check.sh) would catch it.
Env: RUSTC (default `rustc`). Exit 0 iff every check passes.
"""
import os
import re
import subprocess
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import tcb_exec_loc as T  # noqa: E402

RUSTC = os.environ.get("RUSTC", "rustc")
NOOP = "#[cfg(not(verus_keep_ghost))]\nmacro_rules! proof {\n    ($($ghost:tt)*) => {};\n}\n"

CASES = [
    # (name, source, expected counted lines)
    ("all ghost forms are excluded",
     NOOP + "#[cfg(verus_keep_ghost)]\nuse vstd::prelude::*;\n"
     "#[cfg_attr(verus_keep_ghost, verus_spec(r =>\n    ensures r == 1,\n))]\n"
     "pub fn exec_a() -> u32 {\n    proof! {\n        assert(true);\n    }\n    1\n}\n"
     "#[cfg(verus_keep_ghost)]\nverus! {\nspec fn s() -> int { 1 }\n} // verus!\n", 4 + 3),
    ("cfg(not(verus_keep_ghost)) is executable",
     "#[cfg(not(verus_keep_ghost))]\npub fn exec_b() -> u32 { 2 }\n", 2),
    ("cfg(any(verus_keep_ghost, ..)) is executable",
     "#[cfg(any(verus_keep_ghost, not(verus_keep_ghost)))]\npub fn exec_c() -> u32 { 3 }\n", 2),
    ("ghost markers inside comments and strings do nothing",
     "// #[cfg(verus_keep_ghost)]\npub fn exec_d() -> u32 { 4 }\n"
     "/* #[cfg(verus_keep_ghost)] */ pub fn exec_e() -> u32 { 5 }\n"
     "pub const S: &str = \"#[cfg(verus_keep_ghost)] fn x() {}\";\npub fn exec_f() -> u32 { 6 }\n", 5),
    ("braces in literals/comments do not end a ghost block early",
     "#[cfg(verus_keep_ghost)]\nmod g {\n    const A: &str = \"}}\";\n    const B: char = '}';\n    /* } */\n"
     "    const R: &str = r#\"} fn hidden() {} \"#;\n}\npub fn exec_g<'a>(x: &'a u32) -> &'a u32 { x }\n", 1),
    ("exec code on the same line as a ghost item is counted",
     "#[cfg(verus_keep_ghost)] fn g() {} pub fn exec_h() -> u8 { 7 }\n", 1),
    ("proof! is executable unless the no-op macro is defined",
     "macro_rules! proof {\n    ($($t:tt)*) => { $($t)* };\n}\n"
     "pub fn exec_i() -> u32 {\n    proof! {\n        return 9;\n    }\n}\n", 8),
    ("a ghost-only file is excluded whole",
     "//! doc\n#![cfg(verus_keep_ghost)]\npub fn anything() {}\n", 0),
]
REJECT = [
    ("cfg(verus_keep_ghost) on a statement",
     "pub fn exec_j() -> u32 {\n    #[cfg(verus_keep_ghost)]\n    let x = 1;\n    2\n}\n"),
    ("cfg(verus_keep_ghost) on a match arm",
     "pub fn exec_k(v: u8) -> u8 {\n    match v {\n        #[cfg(verus_keep_ghost)]\n        0 => 1,\n"
     "        _ => 2,\n    }\n}\n"),
]


def mir(src, d):
    os.makedirs(d, exist_ok=True)
    p = os.path.join(d, "case.rs")
    open(p, "w", encoding="utf-8", newline="\n").write(src)
    out = os.path.join(d, "case.mir")
    r = subprocess.run([RUSTC, "--edition=2021", "--crate-type=lib", "--crate-name=case", "--emit=mir=" + out,
                        "-A", "warnings", "--check-cfg", "cfg(verus_keep_ghost)", p], capture_output=True, text=True)
    if r.returncode != 0:
        raise RuntimeError(r.stderr[-2000:])
    return re.sub(r"[A-Za-z0-9_]+\.rs:\d+:\d+: \d+:\d+", "F.rs:L:C", open(out, encoding="utf-8").read())


def main():
    fails = 0
    tmp = tempfile.mkdtemp(prefix="tcbloc-")
    for k, (name, src, want) in enumerate(CASES):
        try:
            stripped = T.strip(src)
        except T.GhostError as e:
            print(f"FAIL {name}: rejected ({e})"); fails += 1; continue
        got = T.nlines(stripped)
        lost = [f for f in re.findall(r"fn (exec_\w+)", src) if f"fn {f}" not in stripped]
        same = mir(src, os.path.join(tmp, f"c{k}a")) == mir(stripped, os.path.join(tmp, f"c{k}b"))
        ok = got == want and not lost and same
        fails += not ok
        print(f"{'ok  ' if ok else 'FAIL'} {name}: counted {got} (want {want}), exec lines lost {lost}, same MIR {same}")
    for name, src in REJECT:
        try:
            T.strip(src)
            print(f"FAIL {name}: accepted"); fails += 1
        except T.GhostError as e:
            print(f"ok   {name}: rejected ({e})")
    # negative control: hiding one exec function changes the MIR
    src = CASES[0][1] + "pub fn exec_z() -> u32 { 26 }\n"
    hidden = T.strip(src).replace("pub fn exec_z() -> u32 { 26 }\n", "")
    caught = mir(T.strip(src), os.path.join(tmp, "za")) != mir(hidden, os.path.join(tmp, "zb"))
    fails += not caught
    print(f"{'ok  ' if caught else 'FAIL'} negative control: hiding an exec fn changes the MIR: {caught}")
    print("SELF-TEST", "PASSED" if fails == 0 else f"FAILED ({fails})")
    return 1 if fails else 0


if __name__ == "__main__":
    sys.exit(main())
