# METHODS-B: reproduction

Base: sluicegate `origin/main` 80b28edadd42caa034290198e7567620fcdd866e. Branch `verif/methods-b`.
All commands from the repository root. CI runs exactly these in `.github/workflows/methods-b.yml`.

## Pinned tools

| Tool | Version | Pin |
|---|---|---|
| tamarin-prover | 1.12.0 (`tamarin-prover-1.12.0-linux64-ubuntu.tar.gz`) | sha256 `201be06f469e47cff554df6ca93db8366fc2c69d70c61fcbd1370a1074b469c6` |
| Maude | 3.5.1 (`Maude-3.5.1-linux-x86_64.zip`) | sha256 `72ed1ca87e3b3d0dfc6ee1436baf154bf04c45ff97d521bec040c5e8dfc8f92c` |
| Rust (tests, mutants) | 1.96.0 | `authgate-kernel/Cargo.lock` (`cargo --locked`) |
| Rust (fuzzing) | nightly-2026-12-01 | `verif/methods-b/fuzz/Cargo.lock` (CI fails if it moves) |
| cargo-fuzz | 0.13.2 | `cargo install --locked` |
| proptest / ed25519-dalek / sha2 | 1.11.0 / 2.2.0 / 0.10.9 | Cargo.lock |

Both archive digests were computed locally on 2026-12-22 and match the digests GitHub publishes for the release assets.

## 1. Tamarin (Linux)

```bash
bash formal/tamarin/methods-b/check.sh selftest      # the gate rejects bad summaries
TAMARIN=tamarin-prover bash formal/tamarin/methods-b/check.sh run
```
`run` proves every lemma of the correct model (`--prove --quit-on-warning`) and runs each `BROKEN_*` variant with `-D<VARIANT> --bound=40 --prove=<lemma>`; `expected.txt` is the oracle. Logs: `formal/tamarin/methods-b/out/`.
A single variant by hand: `tamarin-prover -DBROKEN_NO_PARENT_HASH --prove=parent_substitution_impossible formal/tamarin/methods-b/delegation_chain.spthy`; the attack trace opens in `tamarin-prover interactive`.

## 2. Properties, seeds, mutants (any OS; `cargo test`)

```bash
cd authgate-kernel
cargo test --locked --no-default-features --test methods_b_chain_props          # 8 tests
METHODS_B_CASES=1000 cargo test --locked --release --no-default-features --test methods_b_chain_props
METHODS_B_WRITE_SEEDS=1 cargo test --no-default-features --test methods_b_chain_props seeds   # regenerate seeds
cd .. && bash verif/methods-b/mutants.sh                                         # 11 dag.rs mutants must die
```
`--no-default-features` only drops the pyo3 extension feature, which the kernel under test does not use.

Windows (as run locally): `cargo +1.96.0-x86_64-pc-windows-gnu ...` with `PATH=C:\TDM-GCC-64\bin;C:\TDM-GCC-64\x86_64-w64-mingw32\bin;...`, and for `mutants.sh`
`CARGO="cargo +1.96.0-x86_64-pc-windows-gnu" PYTHON=<python.exe>`.

## 3. Fuzzing (Linux, nightly)

```bash
cargo +nightly-2026-12-01 install cargo-fuzz --version 0.13.2 --locked
for t in fuzz_chain_oracle fuzz_verify_oracle; do
  mkdir -p corpus/$t
  cargo +nightly-2026-12-01 fuzz run --fuzz-dir verif/methods-b/fuzz -O --debug-assertions $t \
    corpus/$t verif/methods-b/fuzz/seeds -- -max_total_time=600 -timeout=20 -max_len=512
  cargo +nightly-2026-12-01 fuzz cmin --fuzz-dir verif/methods-b/fuzz -O $t corpus/$t
done
```
A crash input replays as a unit test: `check_chain(&std::fs::read(path)?)` / `check_verify(...)` from `verif/methods-b/oracle/chain_oracle.rs` (the same file the property tests include).
