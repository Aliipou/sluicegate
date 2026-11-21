# verif/aeneas — STATUS: Rust input ready, Lean spec is a `sorry` SKELETON, NEVER RUN
Run: `charon cargo --preset=aeneas` then `aeneas -backend lean ...` (needs OCaml + Charon built against a pinned nightly; Lean 4 backend library). Rust input is the core model with the Kani attributes removed. The model uses `&[Node]` loops with a `while` in `find` - Aeneas needs loops translated (supported) and no unsupported features; unverified.
No claim of verification.
