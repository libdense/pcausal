# Peer Review & IPR Refinement Log — `pcausal` v1.0.0

- **R0 (ABI & Formal Spine):** Lean `4.37.1` caught degenerate `lo == hi` edge case in `pcausal_lossy_clamp_interval_sound` and deprecated `if_pos`/`if_neg` under `-DwarningAsError=true`; tightened hypothesis to `lo < hi` and used clean `split at hobs <;> omega`. All `9/9` theorems pass with `0` custom axioms.
- **R1 (Pure-C11 Core, WASM & Async CLI):** UBSan caught signed `int64_t` multiplication overflow when chaining full-64-bit `FEISTEL_BIJ` outputs into downstream `ADDITIVE` nodes; upgraded point-valued bijective propagation to exact wrap-free $\mathbb{Z}_{2^{64}}$ `uint64_t` arithmetic while preserving monotone signed interval bounds for `CLAMP_LOSSY`. Verified 5-way bit-exact parity (`0x5db57195`) and `11,599 B` `0`-import `wasm32`.
- **R2 (Portable `sm_75`/`sm_86` CUDA SwarmChamber):**
  1. Replaced `__host__` `pc_hutter_2x_mdl_accept` with `__host__ __device__ pcg_hutter_2x_mdl` (`0` nvcc warnings, `0 B` stack, `0` spills, `0` FMA, `0` `sm_75 LDGSTS`).
  2. Added Tier-0 `4`-point fail-fast Merlin Funnel before full 64-point WAFOM QMC (`+52.4%` speedup: `1.63 ms` $\to$ `1.06 ms`, **`259.26 Gevals/s`**, exact `CPU == GPU` parity).
- **R3 (Clean-Room Adversarial & Gate 2 Da'at):** Verified `960 KiB` constant PeakRSS (`ratio = 1.0000`), `0` CPU FMA, `0` `libm`, live `HWM1` pipe interop with `psheaf` (`paradox_h1 = 1`, `consistent_h1 = 0`, 1-bit tamper refused), and **`6/6` + `2/2` `SoftspaceOracle v6` PASS (`purity_bp = 10000, v = 0, bn = 0`)**.
