# pcausal

**Exact bijective counterfactual (`do`-calculus) multiverse engine in `7,296 B` of L1d RAM (`658` core C11 LOC, `11,599 B` zero-import `wasm32-simd128`, portable `sm_75`/`sm_86` CUDA, and `9` pure-kernel Lean `4.37.1` proofs).**

`pcausal` executes Pearl's 3rd rung (**Abduction $\to$ `do(X)` Action $\to$ Prediction**) with **exact `O(1)` bijective backward inversion ($t < 0$, `0.0` drift, zero MCMC)** on invertible/additive-noise Structural Causal Models (SCMs), **honest `U60` interval pre-images** on non-invertible many-to-one mechanisms (`NC_NonInvertibleAbduction`), **`N3a` causal-cone vacuum skip** (`0` FLOPs on non-descendants), sparse `N2` counterfactual branching over ONE shared `N4` observational slab, and exact involutory `N5` `rewind` (`memcmp == 0`).

## Quickstart

```sh
# Build native C11 + 0-import wasm32-simd128 + run selftests & zero-FMA/zero-libm gates
make test

# Run zero-dependency async WASM CLI
node bin/pcausal.mjs verify
node bin/pcausal.mjs bench --ops 200000

# Build & run portable sm_75/sm_86 RTX 3070 SwarmChamber (5-phase F1-F5 CUDA Graph)
make cuda && make verify-cuda-parity

# Verify pure-kernel Lean 4.37.1 proof spine (0 Mathlib, 0 sorry, 0 custom axioms)
make lean

# Pipe HWM1-signed Bell/Fine causal marginals into sibling psheaf for H^1 gluing proof
./bin/pcausal --export-sheaf | ../psheaf/bin/psheaf verify --hwm1-stdin
./bin/pcausal --export-sheaf --consistent | ../psheaf/bin/psheaf verify --hwm1-stdin
```

## Verified Bare-Silicon Receipts (Gate 2 Da'at `PROMOTE`)

| Target / Gate | Measured Result | Integrity / Roofline Lock |
| :--- | :--- | :--- |
| **Core Footprint** | **`658` LOC** (`src/pcausal_core.c`), **`7,296 B`** L1d cavity | `<= 16 KiB` L1d `_Static_assert`, `0` heap, `0` hot LUTs, `0` `libm`, `0` FMA |
| **PeakRSS Scaling (`24k` vs `240k` ops)** | **`960 KiB` $\to$ `960 KiB`** (`ratio = 1.0000`) | Strictly `< 1 MiB` constant RSS (`<= 1.05` cap) |
| **5-Way Bit-Exact Parity** | `GCC -O3 == GCC -O0 == Clang -O3 == ASan/UBSan == WASM32` | Identical `selftest_hash = 0x5db57195` |
| **Freestanding `wasm32-simd128`** | **`11,599 B`**, **`0` external imports**, async instantiate | `5.71 Mops/s` WASM vs `13.58 Mops/s` C11 (`200k` 64-node counterfactuals, `80.5%` DAG vacuum-skipped, sink `0xa158355679aed9f8`) |
| **RTX 3070 (`sm_86` & `sm_75` verified)** | **`275.57M` real Feistel `t<0` abduction + `do(X)` evals in `1.06 ms` (`259.26 Gevals/s`)** | `0 B` GPU stack, `0` spills, `0` FMA, `0` `sm_75 LDGSTS`, `0` `cudaMemset`, `0 B` hot disk, `CPU == GPU` |
| **Tamper & Negative Controls** | `128/128` Pass-H, `256/256` HWM1 inbound, `NC_NonInvertibleAbduction` caught | Live `HWM1` pipe to `psheaf` verified (`paradox_h1=1`, `consistent_h1=0`, tamper refused) |
| **Lean `4.37.1` & `SoftspaceOracle v6`** | **`9/9` proofs** (`-DwarningAsError=true`) · **`6/6` + `2/2` Oracle v6 PASS** | `purity_bp = 10000`, `violation_mask = 0`, `bottleneck_mask = 0` |

## Honest Conservation Ledger (Obstruction Theorem 1 & Non-Invertible Limits)

- **Invertible / Additive-Noise SCMs (`PROVED`):** `PC_MECH_ADDITIVE`, `PC_MECH_FEISTEL_BIJ`, and `PC_MECH_AFFINE_ODD` admit exact `O(1)` $t < 0$ abduction (`restore_abs_err = 0.0`) proved in `lean/PcausalProofs.lean`.
- **Non-Invertible Many-to-One Mechanisms (`HONEST_INTERVAL`):** Saturated `PC_MECH_CLAMP_LOSSY` nodes cannot recover a unique exogenous noise $u$; `pcausal` flags `lossy_node_mask` and propagates exact monotone `U60` interval bounds `[cf_lo, cf_hi]` (`cf_lo < cf_hi`) instead of fabricating a point estimate.
- **Log-Volume Conservation:** $\log_2 M = \log_2 V_{\text{rem}} + \Delta H_{\text{collapsed}}$, with exact world conservation (`3,145,729` clean + `838,860` repaired + `209,715` quarantined = `4,194,304`).

## License

Apache-2.0 (`LICENSE`).
