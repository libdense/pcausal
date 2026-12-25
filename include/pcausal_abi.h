/* pcausal_abi.h — Pure-Softspace / Pure-Softerspace Locked POD ABI for pcausal v1.1.0
 * Exact Pearl 3rd-rung counterfactual (Abduction -> do(X) -> Prediction) engine.
 * Zero dependencies, zero hot LUTs, zero libm, <= 16 KiB L1d hot cavity, stack < 2 KiB, CT MAC.
 * 1-byte HWM1 node state table ([2b N3a | 3b lossy/do heat | 3b out-degree flux]),
 * bidirectional fail-closed HWM1 across CPU/GPU/WASM/pipe, L1 seal memoization,
 * ScCavityTree sparse N2 multiverse with branch query, N5 involutory rewind.
 */
#ifndef PCAUSAL_ABI_H
#define PCAUSAL_ABI_H

#include <stdint.h>
#include <stddef.h>

#include "../build/pcausal_scm.inc"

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
#define PC_MECH_ADDITIVE       0u
#define PC_MECH_FEISTEL_BIJ    1u
#define PC_MECH_AFFINE_ODD     2u
#define PC_MECH_CLAMP_LOSSY    3u

/* N3a 2-bit orthogonal regime trits (0 = non-descendant VACUUM skip -> 0 FLOPs) */
#define PC_N3A_VACUUM          0u
#define PC_N3A_ACTIVE_BIJ      1u
#define PC_N3A_DO_INTERVENED   2u
#define PC_N3A_LOSSY_INTERVAL  3u

/* 1-byte HWM1 state byte pack/unpack: [bits 7..6: N3a | bits 5..3: sensitivity/lossy heat | bits 2..0: out-degree flux] */
static inline uint8_t pc_hwm1_state_pack(uint32_t n3a, uint32_t heat, uint32_t flux) {
    return (uint8_t)(((n3a & 3u) << 6u) | ((heat & 7u) << 3u) | (flux & 7u));
}
static inline uint32_t pc_hwm1_state_n3a(uint8_t s)  { return ((uint32_t)s >> 6u) & 3u; }
static inline uint32_t pc_hwm1_state_heat(uint8_t s) { return ((uint32_t)s >> 3u) & 7u; }
static inline uint32_t pc_hwm1_state_flux(uint8_t s) { return (uint32_t)s & 7u; }

/* 1-byte HWM1 opcode bus (all 7 opcodes actively dispatched) */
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
    uint8_t  node_id;
    uint8_t  mech_op;
    uint8_t  pa0;
    uint8_t  pa1;
    int16_t  w0;
    int16_t  w1;
    int16_t  param_lo;
    int16_t  param_hi;
    uint32_t pass_h_tag;
} PcNode16;

/* ---- 32-Byte Bidirectional HWM1 Opcode Bus Frame (INV-003) ---- */
typedef struct {
    uint32_t magic;
    uint8_t  opcode;
    uint8_t  target_node;
    uint16_t flags;
    int64_t  do_value;
    uint64_t aux_hash;
    uint64_t mac64;
} PcHwm1Frame32;

/* ---- 64-Byte Extended HWM1 Frame (GPU <-> CPU, WASM <-> JS & Sheaf Export) ---- */
typedef struct {
    uint32_t magic;
    uint8_t  opcode;
    uint8_t  n_nodes;
    uint16_t flags;
    uint32_t active_cone_count;
    uint32_t vacuum_skipped;
    int64_t  cf_target_lo;
    int64_t  cf_target_hi;
    uint64_t eval_count;
    uint64_t sink_hash;
    uint64_t seal_l1_lo;
    uint64_t mac64;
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
    int64_t  xor_outcome_delta;
    uint64_t cone_mask;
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
    uint32_t memo_hits;
    uint32_t daat_stamp;
    uint64_t hwm1_key;
    uint64_t last_solved_seal;              /* L1 O(1) seal memoization cache */
    uint64_t lossy_node_mask;
    uint8_t  hwm1_node_state[PC_MAX_NODES]; /* 64 B: 1-byte HWM1 state [2b N3a|3b heat|3b flux] */
    uint64_t desc_mask[PC_MAX_NODES];       /* 512 B */
    PcNode16 nodes[PC_MAX_NODES];           /* 1,024 B */
    int64_t  n4_obs[PC_MAX_NODES];          /* 512 B */
    int64_t  u_abduct_lo[PC_MAX_NODES];     /* 512 B */
    int64_t  u_abduct_hi[PC_MAX_NODES];     /* 512 B */
    int64_t  cf_lo[PC_MAX_NODES];           /* 512 B */
    int64_t  cf_hi[PC_MAX_NODES];           /* 512 B */
    PcBranch32 branches[PC_MAX_BRANCHES];   /* 2,048 B */
    PcN5Undo16 n5_undo[PC_N5_UNDO_SLOTS];   /* 1,024 B */
    PcIncSeal20 l1_seal;                    /* 24 B padded */
    uint64_t rcu_blackboard[8];             /* 64 B zero-IPC memo/summary */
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

/* ---- Constant-Time Branchless Primitives (Zero CT Branch/Div Leaks) ---- */
static inline int pc_ct_eq32(uint32_t a, uint32_t b) {
    uint32_t d = a ^ b;
    return (int)(1u ^ ((d | (0u - d)) >> 31u));
}

static inline int pc_ct_eq64(uint64_t a, uint64_t b) {
    uint64_t d = a ^ b;
    return (int)(1u ^ (uint32_t)((d | (0ULL - d)) >> 63u));
}

static inline uint64_t pc_rotl64(uint64_t x, uint32_t r) {
    uint32_t s = r & 63u;
    return (x << s) | (x >> ((64u - s) & 63u));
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

/* ---- Pure glean 0.8.1 Closed-World SCM & N5 Wrappers (ZERO hand-written inverses!) ---- */
static inline GLEAN_HD uint64_t pc_additive_fwd64(uint64_t u, int64_t lin, int64_t bias) {
    pcausal_scm w = {0};
    w.val[0] = u;
    pc_scm_additive(&w, lin, bias);
    return w.val[0];
}

static inline GLEAN_HD uint64_t pc_additive_inv64(uint64_t x, int64_t lin, int64_t bias) {
    pcausal_scm w = {0};
    w.val[0] = x;
    pc_scm_additive_back(&w, lin, bias);
    return w.val[0];
}

static inline GLEAN_HD uint64_t pc_feistel_fwd64(uint64_t u, uint64_t ctx) {
    pcausal_scm w = {0};
    w.f64_l[0] = (uint32_t)(u >> 32u);
    w.f64_r[0] = (uint32_t)(u & 0xFFFFFFFFULL);
    pc_scm_feistel64(&w, (int64_t)(ctx & 0xFFFFFFFFULL), (int64_t)(ctx >> 32u));
    return ((uint64_t)w.f64_l[0] << 32u) | (uint64_t)w.f64_r[0];
}

static inline GLEAN_HD uint64_t pc_feistel_inv64(uint64_t x, uint64_t ctx) {
    pcausal_scm w = {0};
    w.f64_l[0] = (uint32_t)(x >> 32u);
    w.f64_r[0] = (uint32_t)(x & 0xFFFFFFFFULL);
    pc_scm_feistel64_back(&w, (int64_t)(ctx & 0xFFFFFFFFULL), (int64_t)(ctx >> 32u));
    return ((uint64_t)w.f64_l[0] << 32u) | (uint64_t)w.f64_r[0];
}

static inline GLEAN_HD uint64_t pc_affine_odd_fwd64(uint64_t u, uint64_t a_raw, int64_t lin, int64_t bias) {
    pcausal_scm w = {0};
    w.val[0] = u;
    pc_scm_affine_odd(&w, (int64_t)a_raw, lin, bias);
    return w.val[0];
}

static inline GLEAN_HD uint64_t pc_affine_odd_inv64(uint64_t x, uint64_t a_raw, int64_t lin, int64_t bias) {
    pcausal_scm w = {0};
    w.val[0] = x;
    pc_scm_affine_odd_back(&w, (int64_t)a_raw, lin, bias);
    return w.val[0];
}

static inline GLEAN_HD uint32_t pc_feistel_fwd32(uint32_t u, uint32_t ctx) {
    pcausal_scm w = {0};
    w.f32_l[0] = (uint16_t)(u >> 16u);
    w.f32_r[0] = (uint16_t)(u & 0xFFFFu);
    pc_scm_feistel32(&w, (int64_t)(ctx & 0xFFFFu), (int64_t)(ctx >> 16u));
    return ((uint32_t)w.f32_l[0] << 16u) | (uint32_t)w.f32_r[0];
}

static inline GLEAN_HD uint32_t pc_feistel_inv32(uint32_t x, uint32_t ctx) {
    pcausal_scm w = {0};
    w.f32_l[0] = (uint16_t)(x >> 16u);
    w.f32_r[0] = (uint16_t)(x & 0xFFFFu);
    pc_scm_feistel32_back(&w, (int64_t)(ctx & 0xFFFFu), (int64_t)(ctx >> 16u));
    return ((uint32_t)w.f32_l[0] << 16u) | (uint32_t)w.f32_r[0];
}

static inline GLEAN_HD void pc_n5_overlay_apply(uint64_t *val, PcIncSeal20 *seal,
                                                uint64_t delta, uint64_t seal_old, uint64_t seal_new) {
    pcausal_scm w = {0};
    w.val[0] = *val;
    w.l1_xor[0] = seal->xor_acc;
    w.l1_sum[0] = seal->sum_acc;
    pc_n5_overlay_step(&w, (int64_t)delta, (int64_t)seal_old, (int64_t)seal_new);
    *val = w.val[0];
    seal->xor_acc = w.l1_xor[0];
    seal->sum_acc = w.l1_sum[0];
    seal->change_count++;
}

static inline GLEAN_HD void pc_n5_overlay_rewind(uint64_t *val, PcIncSeal20 *seal,
                                                 uint64_t delta, uint64_t seal_old, uint64_t seal_new) {
    pcausal_scm w = {0};
    w.val[0] = *val;
    w.l1_xor[0] = seal->xor_acc;
    w.l1_sum[0] = seal->sum_acc;
    pc_n5_overlay_step_back(&w, (int64_t)delta, (int64_t)seal_old, (int64_t)seal_new);
    *val = w.val[0];
    seal->xor_acc = w.l1_xor[0];
    seal->sum_acc = w.l1_sum[0];
    seal->change_count++;
}

/* ---- Pass-H 26-bit Standalone Integrity Tag (128/128 tamper catch, CT branchless) ---- */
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
    return pc_ct_eq32(pc_node_pass_h_compute(n, n3a, flags, key), n->pass_h_tag);
}

/* ---- Bidirectional Fail-Closed HWM1 Framing (32 B & 64 B, strictly CT) ---- */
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
    if (!f) return 0;
    return pc_ct_eq32(f->magic, PC_HWM1_MAGIC) & pc_ct_eq64(pc_hwm1_mac32(f, key), f->mac64);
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
    if (!f) return 0;
    return pc_ct_eq32(f->magic, PC_HWM1_MAGIC) & pc_ct_eq64(pc_hwm1_mac64(f, key), f->mac64);
}

/* ---- Branchless Hutter 2x MDL Cutoff Gate (Lean Thm O3 + Shift-Overflow Guard) ---- */
static inline int pc_hutter_2x_mdl_accept(uint64_t bits_saved, uint64_t delta_bits) {
    int zero_d = pc_ct_eq64(delta_bits, 0ULL);
    int gt0 = (int)(bits_saved > 0ULL);
    int no_ovf = pc_ct_eq64(delta_bits >> 63u, 0ULL);
    int gt2d = no_ovf & (int)(bits_saved > (delta_bits << 1u));
    return (zero_d & gt0) | ((zero_d ^ 1) & gt2d);
}

/* ---- Core C11 API (Zero Heap Allocation, 100% Bidirectional HWM1) ---- */
void pcausal_init(PcCavity16K *cav, uint64_t hwm1_key);
int  pcausal_add_node(PcCavity16K *cav, uint8_t mech_op, uint8_t pa0, uint8_t pa1,
                      int16_t w0, int16_t w1, int16_t param_lo, int16_t param_hi);
void pcausal_finalize_dag(PcCavity16K *cav);
int  pcausal_abduct_hwm1(PcCavity16K *cav, const int64_t *obs, const PcHwm1Frame32 *req, PcHwm1Frame64 *resp);
int  pcausal_do_hwm1(PcCavity16K *cav, uint8_t query_node, const PcHwm1Frame32 *req, PcHwm1Frame64 *resp);
int  pcausal_rewind_n5_hwm1(PcCavity16K *cav, const PcHwm1Frame32 *req, PcHwm1Frame64 *resp);
int  pcausal_query_branch(const PcCavity16K *cav, uint32_t branch_idx, int64_t *outcome_delta_out);
int  pcausal_dispatch_hwm1(PcCavity16K *cav, uint8_t query_node, const PcHwm1Frame32 *req, PcHwm1Frame64 *resp);
int  pcausal_selftest(PcCavity16K *cav, PcSelftestReport48 *rep);
uint64_t pcausal_bench_counterfactuals(PcCavity16K *cav, uint32_t ops, uint32_t *vacuum_skips_out);

#ifdef __cplusplus
}
#endif
#endif /* PCAUSAL_ABI_H */
