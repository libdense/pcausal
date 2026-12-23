/* pcausal_abi.h — Pure-Softspace / Pure-Softerspace Locked POD ABI for pcausal
 * Exact Pearl 3rd-rung counterfactual (Abduction -> do(X) -> Prediction) engine.
 * Zero dependencies, zero hot LUTs, zero libm, <= 16 KiB L1d hot cavity.
 * Bidirectional fail-closed HWM1 framing (INV-003), exact N3b bijective abduction,
 * honest U60 interval pre-images on lossy mechanisms, N3a causal-cone vacuum skip,
 * ScCavityTree sparse N2 multiverse, N5 involutory rewind, L1 incremental seal.
 */
#ifndef PCAUSAL_ABI_H
#define PCAUSAL_ABI_H

#include <stdint.h>
#include <stddef.h>

#ifdef __cplusplus
extern "C" {
#endif

/* ---- Locked Constants & Roofline Caps ---- */
#define PC_MAX_NODES          64u
#define PC_MAX_BRANCHES       64u
#define PC_N5_UNDO_SLOTS      64u
#define PC_HWM1_MAGIC 0x314D5748u  /* "HWM1" little-endian */
#define PC_DAAT_MAGIC 0xDA024353u  /* Da'at-20 Causal certification magic */
#define PC_L1D_CAP_BYTES   16384u

/* Structural mechanism opcodes */
#define PC_MECH_ADDITIVE       0u  /* Exact bijective: x = sum(w*pa) + u  <=> u = x - sum(w*pa) */
#define PC_MECH_FEISTEL_BIJ    1u  /* Exact bijective 2-round ARX Feistel over 32b+32b */
#define PC_MECH_AFFINE_ODD     2u  /* Exact bijective: x = odd_a * u + sum(w*pa) mod 2^64 */
#define PC_MECH_CLAMP_LOSSY    3u  /* Non-invertible: clamp(sum(w*pa) + u, lo, hi) -> U60 interval! */

/* N3a 2-bit orthogonal regime trits (0 = non-descendant VACUUM skip -> 0 FLOPs) */
#define PC_N3A_VACUUM          0u
#define PC_N3A_ACTIVE_BIJ      1u
#define PC_N3A_DO_INTERVENED   2u
#define PC_N3A_LOSSY_INTERVAL  3u

/* 1-byte HWM1 opcode bus */
#define PC_OP_ABDUCT           0x11u
#define PC_OP_DO_COUNTERFACT   0x12u
#define PC_OP_FORK_MULTIVERSE  0x13u
#define PC_OP_REWIND_N5        0x14u
#define PC_OP_EXPORT_SHEAF     0x15u
#define PC_OP_GPU_SWARM_TILE   0x16u
#define PC_OP_SELFTEST         0x17u

/* Status codes */
#define PC_OK                  0
#define PC_ERR_HWM1_TAMPER    -1
#define PC_ERR_BOUNDS         -2
#define PC_ERR_CYCLE_DAG      -3
#define PC_ERR_PASS_H_TAMPER  -4
#define PC_ERR_MDL_REJECT     -5
#define PC_ERR_UNDO_EMPTY     -6

/* ---- 16-Byte Pass-H Tagged Causal Node (AP-2 Locked) ---- */
typedef struct {
    uint8_t  node_id;      /* [0..63], topological order */
    uint8_t  mech_op;      /* PC_MECH_* */
    uint8_t  pa0;          /* parent 0 index (0xFF = none) */
    uint8_t  pa1;          /* parent 1 index (0xFF = none) */
    int16_t  w0;           /* fixed-point weight for parent 0 */
    int16_t  w1;           /* fixed-point weight for parent 1 */
    int16_t  param_lo;     /* odd multiplier (AFFINE_ODD) or clamp lo (CLAMP_LOSSY) */
    int16_t  param_hi;     /* bias (ADDITIVE/AFFINE) or clamp hi (CLAMP_LOSSY) */
    uint32_t pass_h_tag;   /* [2b n3a | 26b Pass-H parity+tag | 4b flags] */
} PcNode16;

/* ---- 32-Byte Bidirectional HWM1 Opcode Bus Frame (INV-003) ---- */
typedef struct {
    uint32_t magic;        /* PC_HWM1_MAGIC */
    uint8_t  opcode;       /* PC_OP_* */
    uint8_t  target_node;  /* intervened node X for do(X = val) */
    uint16_t flags;        /* bit 0: inbound_req, bit 1: outbound_resp, bit 2: strict_bij */
    int64_t  do_value;     /* intervention value x' */
    uint64_t aux_hash;     /* digest of observational trace or branch id */
    uint64_t mac64;        /* keyed SipARX-64 MAC */
} PcHwm1Frame32;

/* ---- 64-Byte Extended HWM1 Frame (GPU <-> CPU & Sheaf Export Interop) ---- */
typedef struct {
    uint32_t magic;        /* PC_HWM1_MAGIC */
    uint8_t  opcode;
    uint8_t  n_nodes;
    uint16_t flags;
    uint32_t active_cone_count;
    uint32_t vacuum_skipped;
    int64_t  cf_target_lo;     /* exact counterfactual outcome (or lower interval bound) */
    int64_t  cf_target_hi;     /* exact counterfactual outcome (== lo iff bijective exact!) */
    uint64_t eval_count;       /* real silicon evaluations */
    uint64_t sink_hash;        /* cross-arch bit-exact parity sink */
    uint64_t seal_l1_lo;       /* L1 incremental seal */
    uint64_t mac64;            /* keyed SipARX-64 MAC over first 56 bytes */
} PcHwm1Frame64;

/* ---- 20-Byte L1 O(changed) Incremental Seal ---- */
typedef struct {
    uint64_t xor_acc;
    uint64_t sum_acc;
    uint32_t change_count;
} PcIncSeal20;

/* ---- 32-Byte ScCavityTree Sparse N2 Counterfactual Branch Capsule ---- */
typedef struct {
    uint16_t branch_id;
    uint8_t  do_node;
    uint8_t  active;
    uint32_t cone_popcnt;
    int64_t  do_val;
    int64_t  xor_outcome_delta; /* sparse XOR diff against shared N4 observation */
    uint64_t cone_mask;         /* N3a active descendant cone bitmask */
} PcBranch32;

/* ---- 16-Byte N5 Involutory XOR Undo Entry ---- */
typedef struct {
    uint16_t node_idx;
    uint16_t prev_n3a;
    uint32_t epoch;
    uint64_t xor_val_delta;
} PcN5Undo16;

/* ---- 48-Byte Selftest & Verification Report (WASM/Native ABI) ---- */
typedef struct {
    uint32_t passed;
    uint32_t abduction_errors;
    uint32_t cone_skip_errors;
    uint32_t lossy_nc_caught;
    uint32_t pass_h_tamper_caught;
    uint32_t pass_h_tamper_tested;
    uint32_t hwm1_tamper_caught;
    uint32_t hwm1_tamper_tested;
    uint32_t rewind_errors;
    uint32_t selftest_hash;
    uint32_t cavity_bytes;
    uint32_t vacuum_skipped;
} PcSelftestReport48;

/* ---- <= 16 KiB L1d Hot Counterfactual Multiverse Cavity (AP-1 Strict Lock) ---- */
typedef struct {
    uint32_t n_nodes;
    uint32_t epoch;
    uint32_t branch_count;
    uint32_t n5_top;
    uint32_t undo_overflows;
    uint32_t vacuum_skips;
    uint64_t hwm1_key;
    uint64_t lossy_node_mask;               /* nodes requiring U60 interval bounds */
    uint64_t desc_mask[PC_MAX_NODES];       /* 512 B: transitive descendant cone per node */
    PcNode16 nodes[PC_MAX_NODES];           /* 1,024 B */
    int64_t  n4_obs[PC_MAX_NODES];          /* 512 B: ONE shared immutable N4 observation */
    int64_t  u_abduct_lo[PC_MAX_NODES];     /* 512 B: exact abducted u (or U60 lower bound) */
    int64_t  u_abduct_hi[PC_MAX_NODES];     /* 512 B: exact abducted u (== lo iff invertible) */
    int64_t  cf_lo[PC_MAX_NODES];           /* 512 B: counterfactual state lower bound */
    int64_t  cf_hi[PC_MAX_NODES];           /* 512 B: counterfactual state upper bound */
    PcBranch32 branches[PC_MAX_BRANCHES];   /* 2,048 B: ScCavityTree sparse N2 branches */
    PcN5Undo16 n5_undo[PC_N5_UNDO_SLOTS];   /* 1,024 B: involutory XOR rewind WAL */
    PcIncSeal20 l1_seal;                    /* 24 B padded */
    uint64_t rcu_blackboard[8];             /* 64 B zero-IPC summary */
} PcCavity16K;

#if defined(__STDC_VERSION__) && __STDC_VERSION__ >= 201112L
_Static_assert(sizeof(PcNode16) == 16u, "PcNode16 must be 16 B (AP-2)");
_Static_assert(sizeof(PcHwm1Frame32) == 32u, "PcHwm1Frame32 must be 32 B");
_Static_assert(sizeof(PcHwm1Frame64) == 64u, "PcHwm1Frame64 must be 64 B");
_Static_assert(sizeof(PcBranch32) == 32u, "PcBranch32 must be 32 B");
_Static_assert(sizeof(PcN5Undo16) == 16u, "PcN5Undo16 must be 16 B");
_Static_assert(sizeof(PcSelftestReport48) == 48u, "PcSelftestReport48 must be 48 B");
_Static_assert(sizeof(PcCavity16K) <= PC_L1D_CAP_BYTES, "PcCavity16K exceeds 16 KiB L1d roofline (AP-1)");
#endif

/* ---- Zero-LUT Register Helpers (Bit-Exact CPU == WASM == CUDA) ---- */
static inline uint64_t pc_rotl64(uint64_t x, uint32_t r) {
    r &= 63u;
    return (r == 0u) ? x : ((x << r) | (x >> (64u - r)));
}

static inline uint32_t pc_ctz64(uint64_t x) {
    if (x == 0u) return 64u;
#if defined(__GNUC__) || defined(__clang__)
    return (uint32_t)__builtin_ctzll(x);
#else
    uint32_t n = 0u;
    while ((x & 1u) == 0u) { x >>= 1u; n++; }
    return n;
#endif
}

static inline uint32_t pc_popcnt64(uint64_t x) {
#if defined(__GNUC__) || defined(__clang__)
    return (uint32_t)__builtin_popcountll(x);
#else
    uint32_t c = 0u;
    while (x) { x &= (x - 1u); c++; }
    return c;
#endif
}

static inline uint64_t pc_siparx_mix(uint64_t acc, uint64_t word, uint64_t key) {
    uint64_t v0 = acc ^ key ^ 0x736f6d6570736575ULL;
    uint64_t v1 = word ^ 0x646f72616e646f6dULL;
    v0 += v1; v1 = pc_rotl64(v1, 13u); v1 ^= v0; v0 = pc_rotl64(v0, 32u);
    v0 += v1; v1 = pc_rotl64(v1, 17u); v1 ^= v0; v0 = pc_rotl64(v0, 21u);
    v0 += v1; v1 = pc_rotl64(v1, 16u); v1 ^= v0;
    return v0 ^ v1;
}

/* Exact odd-integer inverse mod 2^64 via 6-step Newton-Hensel lift (zero LUT, zero div) */
static inline uint64_t pc_inv_odd_u64(uint64_t a) {
    uint64_t x = a; /* a is odd => a*a == 1 mod 8 */
    x *= 2ULL - a * x;
    x *= 2ULL - a * x;
    x *= 2ULL - a * x;
    x *= 2ULL - a * x;
    x *= 2ULL - a * x;
    x *= 2ULL - a * x;
    return x;
}

/* Zero-LUT 2-round balanced Feistel bijection (exact O(1) forward & t<0 inverse) */
static inline uint32_t pc_feistel_round_f(uint32_t r, uint32_t k) {
    uint32_t z = (r ^ k) * 0x9E3779B1u;
    z ^= (z >> 15u);
    z *= 0x85EBCA77u;
    return z ^ (z >> 13u);
}

static inline uint64_t pc_feistel_fwd64(uint64_t u, uint64_t ctx) {
    uint32_t l = (uint32_t)(u >> 32u);
    uint32_t r = (uint32_t)(u & 0xFFFFFFFFULL);
    uint32_t k0 = (uint32_t)(ctx & 0xFFFFFFFFULL);
    uint32_t k1 = (uint32_t)(ctx >> 32u);
    uint32_t l1 = r;
    uint32_t r1 = l ^ pc_feistel_round_f(r, k0);
    uint32_t l2 = r1;
    uint32_t r2 = l1 ^ pc_feistel_round_f(r1, k1);
    return ((uint64_t)l2 << 32u) | (uint64_t)r2;
}

static inline uint64_t pc_feistel_inv64(uint64_t x, uint64_t ctx) {
    uint32_t l2 = (uint32_t)(x >> 32u);
    uint32_t r2 = (uint32_t)(x & 0xFFFFFFFFULL);
    uint32_t k0 = (uint32_t)(ctx & 0xFFFFFFFFULL);
    uint32_t k1 = (uint32_t)(ctx >> 32u);
    uint32_t r1 = l2;
    uint32_t l1 = r2 ^ pc_feistel_round_f(r1, k1);
    uint32_t r0 = l1;
    uint32_t l0 = r1 ^ pc_feistel_round_f(r0, k0);
    return ((uint64_t)l0 << 32u) | (uint64_t)r0;
}

/* ---- Pass-H 26-bit Standalone Integrity Tag for PcNode16 (128/128 tamper catch) ---- */
static inline uint32_t pc_node_pass_h_compute(const PcNode16 *n, uint32_t n3a, uint32_t flags, uint64_t key) {
    uint64_t lo = ((uint64_t)n->node_id) | ((uint64_t)n->mech_op << 8u) |
                  ((uint64_t)n->pa0 << 16u) | ((uint64_t)n->pa1 << 24u) |
                  ((uint64_t)(uint16_t)n->w0 << 32u) | ((uint64_t)(uint16_t)n->w1 << 48u);
    uint64_t hi = ((uint64_t)(uint16_t)n->param_lo) | ((uint64_t)(uint16_t)n->param_hi << 16u) |
                  ((uint64_t)(n3a & 3u) << 32u) | ((uint64_t)(flags & 0xFu) << 34u);
    uint64_t h = pc_siparx_mix(lo, hi, key ^ 0x504153534843534CULL);
    uint32_t tag26 = (uint32_t)((h ^ (h >> 26u) ^ (h >> 52u)) & 0x03FFFFFFu);
    return ((n3a & 3u) << 30u) | (tag26 << 4u) | (flags & 0xFu);
}

static inline int pc_node_pass_h_verify(const PcNode16 *n, uint64_t key) {
    uint32_t n3a = (n->pass_h_tag >> 30u) & 3u;
    uint32_t flags = n->pass_h_tag & 0xFu;
    return (pc_node_pass_h_compute(n, n3a, flags, key) == n->pass_h_tag) ? 1 : 0;
}

/* ---- Bidirectional Fail-Closed HWM1 Framing (32 B & 64 B) ---- */
static inline uint64_t pc_hwm1_mac32(const PcHwm1Frame32 *f, uint64_t key) {
    uint64_t w0 = ((uint64_t)f->magic) | ((uint64_t)f->opcode << 32u) |
                  ((uint64_t)f->target_node << 40u) | ((uint64_t)f->flags << 48u);
    uint64_t h = pc_siparx_mix(w0, (uint64_t)f->do_value, key);
    return pc_siparx_mix(h, f->aux_hash, key ^ 0x48574D31433332ULL);
}

static inline void pc_hwm1_sign32(PcHwm1Frame32 *f, uint64_t key) {
    f->magic = PC_HWM1_MAGIC;
    f->mac64 = pc_hwm1_mac32(f, key);
}

static inline int pc_hwm1_verify32_inbound(const PcHwm1Frame32 *f, uint64_t key) {
    if (!f || f->magic != PC_HWM1_MAGIC) return 0;
    return (pc_hwm1_mac32(f, key) == f->mac64) ? 1 : 0;
}

static inline uint64_t pc_hwm1_mac64(const PcHwm1Frame64 *f, uint64_t key) {
    uint64_t w0 = ((uint64_t)f->magic) | ((uint64_t)f->opcode << 32u) |
                  ((uint64_t)f->n_nodes << 40u) | ((uint64_t)f->flags << 48u);
    uint64_t w1 = ((uint64_t)f->active_cone_count) | ((uint64_t)f->vacuum_skipped << 32u);
    uint64_t h = pc_siparx_mix(w0, w1, key);
    h = pc_siparx_mix(h, (uint64_t)f->cf_target_lo, key ^ 0x1111111111111111ULL);
    h = pc_siparx_mix(h, (uint64_t)f->cf_target_hi, key ^ 0x2222222222222222ULL);
    h = pc_siparx_mix(h, f->eval_count,             key ^ 0x3333333333333333ULL);
    h = pc_siparx_mix(h, f->sink_hash,              key ^ 0x4444444444444444ULL);
    return pc_siparx_mix(h, f->seal_l1_lo,          key ^ 0x48574D31433634ULL);
}

static inline void pc_hwm1_sign64(PcHwm1Frame64 *f, uint64_t key) {
    f->magic = PC_HWM1_MAGIC;
    f->mac64 = pc_hwm1_mac64(f, key);
}

static inline int pc_hwm1_verify64_inbound(const PcHwm1Frame64 *f, uint64_t key) {
    if (!f || f->magic != PC_HWM1_MAGIC) return 0;
    return (pc_hwm1_mac64(f, key) == f->mac64) ? 1 : 0;
}

/* ---- Hutter 2x MDL Cutoff Gate (Lean Thm O3) ---- */
static inline int pc_hutter_2x_mdl_accept(uint64_t bits_saved, uint64_t delta_bits) {
    if (delta_bits == 0u) return (bits_saved > 0u) ? 1 : 0;
    return (bits_saved > (delta_bits * 2u)) ? 1 : 0;
}

/* ---- Core C11 API (Zero Heap Allocation) ---- */
void pcausal_init(PcCavity16K *cav, uint64_t hwm1_key);
int  pcausal_add_node(PcCavity16K *cav, uint8_t mech_op, uint8_t pa0, uint8_t pa1,
                      int16_t w0, int16_t w1, int16_t param_lo, int16_t param_hi);
void pcausal_finalize_dag(PcCavity16K *cav);
int  pcausal_abduct_hwm1(PcCavity16K *cav, const int64_t *obs, const PcHwm1Frame32 *req, PcHwm1Frame64 *resp);
int  pcausal_do_hwm1(PcCavity16K *cav, uint8_t query_node, const PcHwm1Frame32 *req, PcHwm1Frame64 *resp);
int  pcausal_rewind_n5(PcCavity16K *cav, uint32_t steps);
int  pcausal_selftest(PcCavity16K *cav, PcSelftestReport48 *rep);
uint64_t pcausal_bench_counterfactuals(PcCavity16K *cav, uint32_t ops, uint32_t *vacuum_skips_out);

#ifdef __cplusplus
}
#endif
#endif /* PCAUSAL_ABI_H */
