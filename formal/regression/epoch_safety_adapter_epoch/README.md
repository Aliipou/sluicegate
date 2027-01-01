# Regression artefact: EpochSafety violated when the adapter chooses the epoch (MB-F1)

TLC wrote this counterexample on 2026-12-27 for `formal/MC_AuthGateV3_broken_adapter_epoch.cfg`, which sets `AdapterChoosesEpoch = TRUE`. The run ended with exit 12 and `Invariant EpochSafety is violated`.

What the trace shows:
- The host's `global_epoch` is 1.
- The adapter-built action claims `claimed_epoch = 0`.
- The action carries a root capability from epoch 0.
- The action is audited as `Permit` with `epoch_at = 1`.

Protocol v1 had this flaw. Protocol v2 (`docs/PROTOCOL_V2.md`) takes the epoch only from the host's `TrustedState`. `formal.yml` re-runs the broken configuration and requires that it still violates `EpochSafety`, so that the model keeps catching the bug.

The trace is kept unchanged as evidence. CI does not run it: the TLC trace format depends on the TLC version.
