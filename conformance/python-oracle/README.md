# Python oracle

Does this repository's Rust give the same allow, deny and error answers as its shipped Python? This directory
runs both on the same inputs, records every answer, and names the cause of every difference.

Start with [AGREEMENT.md](AGREEMENT.md): the counts, the causes with a ruling on each, and the coverage.

| File | What it is |
|---|---|
| `oracle.py` | The scenarios, and a driver that runs them on the Python classes or on the PyO3 classes |
| `vectors_v1.jsonl` | Each scenario with the answer of the Python at commit `0d134e6` |
| `authgate-kernel/tests/python_oracle_replay.rs` | Replays them on `engine::verify` and on `tcb::CallGate` with real signatures |
| `explain.py` | Finds the cause of each difference; fails on one it cannot explain |
| `differences.json` | One entry per cause: which side is right, and why |
| `agreement_v1.jsonl` | Per vector and surface: agree or not, the cause, the Rust answer |
| `planted_bugs.py` | Breaks the Rust in 23 ways; the replay must notice each |

The two `.jsonl` files here are the originals. The Rust test reads copies in `authgate-kernel/tests/python_oracle/`,
because `cargo-mutants` copies only that crate. `SOURCES.sha256` there records the source path and sha256 of each,
and CI fails if a copy differs.

## Changing something

A change to the Rust that alters an answer makes the replay fail. If the new answer is intended: take
`agreement_v1.jsonl` and `AGREEMENT.md` from the `python-oracle` artifact of the failed run, renew the copy and
its line in `SOURCES.sha256`, adjust the switch in
`explain.py` and the entry in `differences.json`, and say in the pull request which answers moved. Do not edit
`vectors_v1.jsonl`: it is what the Python said.

## What this does not show

- Signatures. The Python has none, so forged or malleable signatures have no Python answer to compare with.
- The HTTP API, MCP gate, CLI, key rotation, audit log, policy language and extensions. They are not in it yet.
- Time passing. Every vector is decided at one frozen instant.
- That either side is right where both agree. For example both permit in the exact second of expiry (D-03 says no).
- That an adapter fills in the CallGate request honestly. The mapping from a Python claim to a signed proof is the
  one in the replay test.
