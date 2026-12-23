# pcausal

**Exact bijective counterfactual (`do`-calculus) multiverse engine in `7,376 B` of L1d RAM (`777` core C11 LOC, `8,121 B` zero-import `wasm32-simd128`, `100%`-occupancy portable `sm_75`/`sm_86` CUDA at `171.05 Gevals/s`, and `9` pure-kernel Lean `4.37.1` proofs).**

`pcausal` executes Pearl's 3rd rung (**Abduction $\to$ `do(X)` Action $\to$ Prediction**) with **exact `O(1)` bijective backward inversion ($t < 0$, `0.0` drift, zero MCMC)** on invertible/additive-noise Structural Causal Models (SCMs), **honest `U60` interval pre-images** on non-invertible many-to-one mechanisms (`NC_NonInvertibleAbduction`), **`N3a` causal-cone vacuum skip** (`0` FLOPs on non-descendants), 1-byte `HWM1` state tables (`hwm1_node_state[64]`, on-GPU `16 KiB` `Hwm1BasinTable16K`), sparse `N2` counterfactual branching over ONE shared `N4` observational slab, and exact involutory `N5` `rewind` (`memcmp == 0`) with end-to-end bidirectional constant-time `HWM1` framing across C11, WASM $\leftrightarrow$ JS, and GPU $\leftrightarrow$ Host.

## Quickstart

```sh
# Build native C11 + 0-import wasm32-simd128 + run selftests & zero-FMA/zero-libm gates
make test

# Run zero-dependency async WASM CLI (bidirectional JS <-> WASM HWM1 verified)
node bin/pcausal.mjs verify
node bin/pcausal.mjs bench --ops 200000

# Build & run portable sm_75/sm_86 RTX 3070 SwarmChamber (5-phase F1-F5 CUDA Graph, 100% SM occupancy)
make cuda && make verify-cuda-parity

# Verify pure-kernel Lean 4.37.1 proof spine (0 Mathlib, 0 sorry, 0 custom axioms)
make lean

# Pipe HWM1-signed Bell/Fine causal marginals into sibling psheaf for H^1 gluing proof
./bin/pcausal --export-sheaf | ../psheaf/bin/psheaf verify --hwm1-stdin
./bin/pcausal --export-sheaf --consistent | ../psheaf/bin/psheaf verify --hwm1-stdin
```

## Verified Bare-Silicon Receipts (`v1.1.0` — Gate 2 Da'at `PROMOTE`)

| Target / Gate | Measured Result | Integrity / Roofline Lock |
| :--- | :--- | :--- |
| **Core Footprint** | **`777` LOC** (`src/pcausal_core.c`), **`7,376 B`** L1d cavity, **`7,568 B`** ELF `.bss` | `<= 16 KiB` L1d `_Static_assert`, `< 2 KiB` C11 stack, `0` heap, `0` hot LUTs, `0` `libm`, `0` FMA |
| **1-Byte `HWM1` State Tables** | `hwm1_node_state[64]`, GPU `Hwm1BasinTable16K` (`16 KiB`) | `[2b N3a \| 3b defect heat \| 3b coupling flux]` + `L1` seal memoization + live branch query |
| **PeakRSS Scaling (`24k` vs `240k` ops)** | **`952 KiB` $\to$ `960 KiB`** (`ratio = 1.0084`) | Strictly `< 1 MiB` constant RSS (`<= 1.05` cap) |
| **5-Way Bit-Exact Parity** | `GCC -O3 == GCC -O0 == Clang -O3 == ASan/UBSan == WASM32` | Identical `selftest_hash = 0x5db57195` |
| **Freestanding `wasm32-simd128`** | **`8,121 B`**, **`0` external imports**, async instantiate, bidirectional JS $\leftrightarrow$ WASM `HWM1` | Bit-exact `200k` 64-node counterfactual sink `0x9f4a176c6955e7ff` (`80.5%` DAG vacuum-skipped) |
| **RTX 3070 (`sm_86` & `sm_75` verified)** | **`271.98M` real Feistel `t<0` abduction + `do(X)` evals in `1.59 ms` (`171.05 Gevals/s`)** | `40` regs `sm_86` (`100%` occ), `46 <= 64` regs `sm_75` (`100%` occ), `208/276` live `BAR.RED.AND` skips, device-signed GPU $\to$ Host `HWM1` verified, `0 B` stack/spills, `0` FMA, `0` `sm_75 LDGSTS`, `0` `cudaMemset`, `0 B` hot disk, `CPU == GPU` |
| **Tamper & Negative Controls** | `128/128` Pass-H, `256/256` HWM1 inbound, `NC_NonInvertibleAbduction` caught | Constant-time (`--strict-ct`), live `HWM1` pipe to `psheaf` (`paradox_h1=1`, `consistent_h1=0`, 1-bit tamper refused) |
| **Lean `4.37.1` & `SoftspaceOracle v7`** | **`9/9` proofs** (`-DwarningAsError=true`) · **`6/6` + `2/2` Oracle v7 PASS** | `purity_bp = 10000`, `violation_mask = 0`, `bottleneck_mask = 0`, `0` unused opcodes |

## Honest Conservation Ledger (Obstruction Theorem 1 & Non-Invertible Limits)

- **Invertible / Additive-Noise SCMs (`PROVED`):** `PC_MECH_ADDITIVE`, `PC_MECH_FEISTEL_BIJ`, and `PC_MECH_AFFINE_ODD` admit exact `O(1)` $t < 0$ abduction (`restore_abs_err = 0.0`) proved in `lean/PcausalProofs.lean`.
- **Non-Invertible Many-to-One Mechanisms (`HONEST_INTERVAL`):** Saturated `PC_MECH_CLAMP_LOSSY` nodes cannot recover a unique exogenous noise $u$; `pcausal` flags `lossy_node_mask` and propagates exact monotone `U60` interval bounds `[cf_lo, cf_hi]` (`cf_lo < cf_hi`) instead of fabricating a point estimate.
- **Log-Volume Conservation:** $\log_2 M = \log_2 V_{\text{rem}} + \Delta H_{\text{collapsed}}$, with exact world conservation (`3,161,088` clean + `774,912` repaired + `258,304` quarantined = `4,194,304`).

## License

Apache-2.0 (`LICENSE`).
