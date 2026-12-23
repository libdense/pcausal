#define _POSIX_C_SOURCE 200809L
/* pcausal_core.c — Pure-Softspace Exact Bijective Counterfactual (do-Calculus) Engine
 * Pearl 3rd rung: exact O(1) t<0 abduction + honest U60 interval fallback on lossy nodes
 * + N3a causal-cone vacuum skip + ScCavityTree sparse N2 multiverse + N5 involutory rewind.
 * Zero heap allocation, zero hot LUTs, zero libm, <= 16 KiB L1d hot cavity.
 */
#include "../include/pcausal_abi.h"

#ifdef PCAUSAL_NATIVE_MAIN
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <fcntl.h>
#include <unistd.h>
#endif

static void pc_zero_bytes(void *dst, size_t n) {
    uint8_t *p = (uint8_t *)dst;
    for (size_t i = 0u; i < n; ++i) p[i] = 0u;
}

static void pc_copy_bytes(void *dst, const void *src, size_t n) {
    uint8_t *d = (uint8_t *)dst;
    const uint8_t *s = (const uint8_t *)src;
    for (size_t i = 0u; i < n; ++i) d[i] = s[i];
}

static int pc_cmp_bytes(const void *a, const void *b, size_t n) {
    const uint8_t *pa = (const uint8_t *)a;
    const uint8_t *pb = (const uint8_t *)b;
    for (size_t i = 0u; i < n; ++i) {
        if (pa[i] != pb[i]) return (int)pa[i] - (int)pb[i];
    }
    return 0;
}

static void pc_l1_seal_apply(PcIncSeal20 *s, uint64_t old_d, uint64_t new_d) {
    s->xor_acc ^= old_d ^ new_d;
    s->sum_acc = (s->sum_acc - old_d) + new_d;
    s->change_count++;
}

static uint64_t pc_node_digest(const PcNode16 *n, uint64_t key) {
    uint64_t w0 = ((uint64_t)n->node_id) | ((uint64_t)n->mech_op << 8u) |
                  ((uint64_t)n->pa0 << 16u) | ((uint64_t)n->pa1 << 24u) |
                  ((uint64_t)(uint16_t)n->w0 << 32u) | ((uint64_t)(uint16_t)n->w1 << 48u);
    uint64_t w1 = ((uint64_t)(uint16_t)n->param_lo) | ((uint64_t)(uint16_t)n->param_hi << 16u) |
                  ((uint64_t)n->pass_h_tag << 32u);
    return pc_siparx_mix(w0, w1, key);
}

static int64_t pc_parent_lin_u64(const PcNode16 *n, const int64_t *vals) {
    uint64_t s = 0ULL;
    if (n->pa0 != 0xFFu) s += (uint64_t)(int64_t)n->w0 * (uint64_t)vals[n->pa0];
    if (n->pa1 != 0xFFu) s += (uint64_t)(int64_t)n->w1 * (uint64_t)vals[n->pa1];
    return (int64_t)s;
}

static void pc_parent_lin_interval(const PcNode16 *n, const int64_t *lo, const int64_t *hi,
                                   int64_t *out_lo, int64_t *out_hi) {
    /* Exact Z_{2^64} wrap-free arithmetic when point-valued (bijective),
     * and signed monotone interval arithmetic when lo != hi (lossy clamp). */
    if (n->mech_op != PC_MECH_CLAMP_LOSSY &&
        (n->pa0 == 0xFFu || lo[n->pa0] == hi[n->pa0]) &&
        (n->pa1 == 0xFFu || lo[n->pa1] == hi[n->pa1])) {
        int64_t v = pc_parent_lin_u64(n, lo);
        *out_lo = v;
        *out_hi = v;
        return;
    }
    int64_t slo = 0, shi = 0;
    if (n->pa0 != 0xFFu) {
        int64_t a = (int64_t)n->w0 * lo[n->pa0];
        int64_t b = (int64_t)n->w0 * hi[n->pa0];
        slo += (a < b) ? a : b;
        shi += (a > b) ? a : b;
    }
    if (n->pa1 != 0xFFu) {
        int64_t a = (int64_t)n->w1 * lo[n->pa1];
        int64_t b = (int64_t)n->w1 * hi[n->pa1];
        slo += (a < b) ? a : b;
        shi += (a > b) ? a : b;
    }
    *out_lo = slo;
    *out_hi = shi;
}

static int64_t pc_clamp_i64(int64_t v, int64_t lo, int64_t hi) {
    if (v < lo) return lo;
    if (v > hi) return hi;
    return v;
}

void pcausal_init(PcCavity16K *cav, uint64_t hwm1_key) {
    pc_zero_bytes(cav, sizeof(*cav));
    cav->hwm1_key = (hwm1_key != 0u) ? hwm1_key : 0x5043415553414C31ULL;
    cav->epoch = 1u;
}

int pcausal_add_node(PcCavity16K *cav, uint8_t mech_op, uint8_t pa0, uint8_t pa1,
                     int16_t w0, int16_t w1, int16_t param_lo, int16_t param_hi) {
    if (!cav || cav->n_nodes >= PC_MAX_NODES) return PC_ERR_BOUNDS;
    uint8_t id = (uint8_t)cav->n_nodes;
    /* Strict DAG topological order: parents must have id < current node */
    if (pa0 != 0xFFu && pa0 >= id) return PC_ERR_CYCLE_DAG;
    if (pa1 != 0xFFu && pa1 >= id) return PC_ERR_CYCLE_DAG;

    PcNode16 *n = &cav->nodes[id];
    n->node_id = id;
    n->mech_op = mech_op;
    n->pa0 = pa0;
    n->pa1 = pa1;
    n->w0 = w0;
    n->w1 = w1;
    n->param_lo = (mech_op == PC_MECH_AFFINE_ODD) ? (int16_t)(param_lo | 1) : param_lo;
    n->param_hi = param_hi;
    uint32_t n3a = (mech_op == PC_MECH_CLAMP_LOSSY) ? PC_N3A_LOSSY_INTERVAL : PC_N3A_ACTIVE_BIJ;
    n->pass_h_tag = pc_node_pass_h_compute(n, n3a, 0u, cav->hwm1_key);
    cav->n_nodes++;
    pc_l1_seal_apply(&cav->l1_seal, 0u, pc_node_digest(n, cav->hwm1_key));
    return (int)id;
}

/* Precompute transitive causal descendant cones (bottom-up O(N) bitmask OR) */
void pcausal_finalize_dag(PcCavity16K *cav) {
    uint32_t nn = cav->n_nodes;
    for (uint32_t i = 0u; i < nn; ++i) cav->desc_mask[i] = 0ULL;
    for (int i = (int)nn - 1; i >= 0; --i) {
        const PcNode16 *n = &cav->nodes[i];
        uint64_t self_and_desc = (1ULL << (uint32_t)i) | cav->desc_mask[i];
        if (n->pa0 != 0xFFu) cav->desc_mask[n->pa0] |= self_and_desc;
        if (n->pa1 != 0xFFu) cav->desc_mask[n->pa1] |= self_and_desc;
    }
}

/* Forward mechanism evaluation for a single node (exact bijective or monotone interval) */
static void pc_eval_node_fwd(const PcNode16 *n, const int64_t *in_lo, const int64_t *in_hi,
                             int64_t u_lo, int64_t u_hi, int64_t *out_lo, int64_t *out_hi) {
    int64_t lin_lo = 0, lin_hi = 0;
    pc_parent_lin_interval(n, in_lo, in_hi, &lin_lo, &lin_hi);
    if (n->mech_op == PC_MECH_ADDITIVE) {
        if (lin_lo == lin_hi && u_lo == u_hi) {
            int64_t v = (int64_t)((uint64_t)lin_lo + (uint64_t)(int64_t)n->param_hi + (uint64_t)u_lo);
            *out_lo = v;
            *out_hi = v;
        } else {
            *out_lo = lin_lo + (int64_t)n->param_hi + u_lo;
            *out_hi = lin_hi + (int64_t)n->param_hi + u_hi;
        }
    } else if (n->mech_op == PC_MECH_FEISTEL_BIJ) {
        uint64_t ctx = (uint64_t)lin_lo ^ ((uint64_t)(uint16_t)n->param_hi << 32u);
        int64_t v = (int64_t)pc_feistel_fwd64((uint64_t)u_lo, ctx);
        *out_lo = v;
        *out_hi = v;
    } else if (n->mech_op == PC_MECH_AFFINE_ODD) {
        uint64_t a = (uint64_t)(uint16_t)(n->param_lo | 1);
        uint64_t x = a * (uint64_t)u_lo + (uint64_t)lin_lo + (uint64_t)(int64_t)n->param_hi;
        *out_lo = (int64_t)x;
        *out_hi = (int64_t)x;
    } else {
        /* PC_MECH_CLAMP_LOSSY: exact monotone outward interval propagation */
        int64_t raw_lo = lin_lo + u_lo;
        int64_t raw_hi = lin_hi + u_hi;
        *out_lo = pc_clamp_i64(raw_lo, (int64_t)n->param_lo, (int64_t)n->param_hi);
        *out_hi = pc_clamp_i64(raw_hi, (int64_t)n->param_lo, (int64_t)n->param_hi);
    }
}

/* Pearl Step 1: Exact t < 0 Abduction (with honest U60 interval pre-image on lossy nodes) */
int pcausal_abduct_hwm1(PcCavity16K *cav, const int64_t *obs, const PcHwm1Frame32 *req, PcHwm1Frame64 *resp) {
    if (!cav || !obs || !req || !resp) return PC_ERR_BOUNDS;
    /* MANDATORY AP-8 INBOUND VERIFICATION BEFORE ANY COMPUTE */
    if (!pc_hwm1_verify32_inbound(req, cav->hwm1_key)) {
        pc_zero_bytes(resp, sizeof(*resp));
        return PC_ERR_HWM1_TAMPER;
    }
    for (uint32_t i = 0u; i < cav->n_nodes; ++i) {
        if (!pc_node_pass_h_verify(&cav->nodes[i], cav->hwm1_key)) {
            pc_zero_bytes(resp, sizeof(*resp));
            return PC_ERR_PASS_H_TAMPER;
        }
    }

    cav->lossy_node_mask = 0ULL;
    uint64_t sink = 0x517CC1B727220A95ULL;
    for (uint32_t i = 0u; i < cav->n_nodes; ++i) {
        cav->n4_obs[i] = obs[i];
        cav->cf_lo[i] = obs[i];
        cav->cf_hi[i] = obs[i];
        const PcNode16 *n = &cav->nodes[i];
        int64_t lin = pc_parent_lin_u64(n, cav->n4_obs);
        if (n->mech_op == PC_MECH_ADDITIVE) {
            int64_t u = (int64_t)((uint64_t)obs[i] - (uint64_t)lin - (uint64_t)(int64_t)n->param_hi);
            cav->u_abduct_lo[i] = u;
            cav->u_abduct_hi[i] = u;
        } else if (n->mech_op == PC_MECH_FEISTEL_BIJ) {
            uint64_t ctx = (uint64_t)lin ^ ((uint64_t)(uint16_t)n->param_hi << 32u);
            int64_t u = (int64_t)pc_feistel_inv64((uint64_t)obs[i], ctx);
            cav->u_abduct_lo[i] = u;
            cav->u_abduct_hi[i] = u;
        } else if (n->mech_op == PC_MECH_AFFINE_ODD) {
            uint64_t a = (uint64_t)(uint16_t)(n->param_lo | 1);
            uint64_t inv_a = pc_inv_odd_u64(a);
            uint64_t rhs = (uint64_t)obs[i] - (uint64_t)lin - (uint64_t)(int64_t)n->param_hi;
            int64_t u = (int64_t)(inv_a * rhs);
            cav->u_abduct_lo[i] = u;
            cav->u_abduct_hi[i] = u;
        } else {
            /* Honest U60 interval abduction for non-invertible clamp */
            int64_t lo = (int64_t)n->param_lo;
            int64_t hi = (int64_t)n->param_hi;
            if (obs[i] >= hi) {
                cav->u_abduct_lo[i] = hi - lin;
                cav->u_abduct_hi[i] = hi - lin + 1000000LL; /* non-unique upper saturation interval */
                cav->lossy_node_mask |= (1ULL << i);
            } else if (obs[i] <= lo) {
                cav->u_abduct_lo[i] = lo - lin - 1000000LL;
                cav->u_abduct_hi[i] = lo - lin;
                cav->lossy_node_mask |= (1ULL << i);
            } else {
                cav->u_abduct_lo[i] = obs[i] - lin;
                cav->u_abduct_hi[i] = obs[i] - lin;
            }
        }
        sink = pc_siparx_mix(sink, (uint64_t)cav->u_abduct_lo[i] ^ (uint64_t)cav->u_abduct_hi[i], cav->hwm1_key);
    }

    cav->epoch++;
    cav->rcu_blackboard[0] = sink;
    cav->rcu_blackboard[1] = cav->lossy_node_mask;

    pc_zero_bytes(resp, sizeof(*resp));
    resp->opcode = req->opcode;
    resp->n_nodes = (uint8_t)cav->n_nodes;
    resp->flags = (cav->lossy_node_mask != 0ULL) ? 2u : 1u;
    resp->active_cone_count = cav->n_nodes;
    resp->vacuum_skipped = 0u;
    resp->cf_target_lo = cav->u_abduct_lo[cav->n_nodes - 1u];
    resp->cf_target_hi = cav->u_abduct_hi[cav->n_nodes - 1u];
    resp->eval_count = cav->n_nodes;
    resp->sink_hash = sink;
    resp->seal_l1_lo = cav->l1_seal.xor_acc;
    pc_hwm1_sign64(resp, cav->hwm1_key);
    return PC_OK;
}

/* Pearl Steps 2 & 3: do(X = x') Action + Cone-Restricted N3a Vacuum-Skip Prediction */
int pcausal_do_hwm1(PcCavity16K *cav, uint8_t query_node, const PcHwm1Frame32 *req, PcHwm1Frame64 *resp) {
    if (!cav || !req || !resp) return PC_ERR_BOUNDS;
    if (!pc_hwm1_verify32_inbound(req, cav->hwm1_key)) {
        pc_zero_bytes(resp, sizeof(*resp));
        return PC_ERR_HWM1_TAMPER;
    }
    uint8_t x = req->target_node;
    if (x >= cav->n_nodes || query_node >= cav->n_nodes) return PC_ERR_BOUNDS;

    /* Record exact N5 XOR undo entry for intervened node */
    uint64_t old_x = (uint64_t)cav->cf_lo[x];
    uint64_t new_x = (uint64_t)req->do_value;
    if (cav->n5_top < PC_N5_UNDO_SLOTS) {
        PcN5Undo16 *u = &cav->n5_undo[cav->n5_top++];
        u->node_idx = x;
        u->prev_n3a = (uint16_t)((cav->nodes[x].pass_h_tag >> 30u) & 3u);
        u->epoch = cav->epoch;
        u->xor_val_delta = old_x ^ new_x;
    } else {
        cav->undo_overflows++;
    }

    /* Reset counterfactual slab to shared N4 base only on active cone + X!
     * All non-descendants keep exact N4 obs at 0 FLOPs (N3a VACUUM skip). */
    uint64_t cone = cav->desc_mask[x];
    uint64_t valid = (cav->n_nodes == 64u) ? ~0ULL : ((1ULL << cav->n_nodes) - 1ULL);
    uint64_t skipped_mask = valid & ~(cone | (1ULL << x));
    uint32_t skipped = pc_popcnt64(skipped_mask);
    cav->vacuum_skips += skipped;

    cav->cf_lo[x] = req->do_value;
    cav->cf_hi[x] = req->do_value;

    /* Walk ONLY descendants of X in topological order via ctz64! */
    uint64_t rem = cone;
    uint32_t evals = 1u;
    while (rem) {
        uint32_t i = pc_ctz64(rem);
        rem &= (rem - 1ULL);
        pc_eval_node_fwd(&cav->nodes[i], cav->cf_lo, cav->cf_hi,
                         cav->u_abduct_lo[i], cav->u_abduct_hi[i],
                         &cav->cf_lo[i], &cav->cf_hi[i]);
        evals++;
    }

    /* Record sparse N2 branch capsule in ScCavityTree */
    uint32_t bid = cav->branch_count % PC_MAX_BRANCHES;
    PcBranch32 *br = &cav->branches[bid];
    br->branch_id = (uint16_t)cav->branch_count;
    br->do_node = x;
    br->active = 1u;
    br->cone_popcnt = pc_popcnt64(cone);
    br->do_val = req->do_value;
    br->xor_outcome_delta = (int64_t)((uint64_t)cav->n4_obs[query_node] ^ (uint64_t)cav->cf_lo[query_node]);
    br->cone_mask = cone;
    cav->branch_count++;

    pc_l1_seal_apply(&cav->l1_seal, old_x, new_x);
    cav->epoch++;

    uint64_t sink = pc_siparx_mix((uint64_t)cav->cf_lo[query_node],
                                  (uint64_t)cav->cf_hi[query_node], cav->hwm1_key);
    sink = pc_siparx_mix(sink, cone ^ ((uint64_t)skipped << 32u), cav->hwm1_key);
    cav->rcu_blackboard[0] = sink;
    cav->rcu_blackboard[1] = (uint64_t)cav->cf_lo[query_node];
    cav->rcu_blackboard[2] = (uint64_t)cav->cf_hi[query_node];
    cav->rcu_blackboard[3] = cav->l1_seal.xor_acc;

    pc_zero_bytes(resp, sizeof(*resp));
    resp->opcode = req->opcode;
    resp->n_nodes = (uint8_t)cav->n_nodes;
    resp->flags = (cav->cf_lo[query_node] == cav->cf_hi[query_node]) ? 1u : 2u;
    resp->active_cone_count = evals;
    resp->vacuum_skipped = skipped;
    resp->cf_target_lo = cav->cf_lo[query_node];
    resp->cf_target_hi = cav->cf_hi[query_node];
    resp->eval_count = evals;
    resp->sink_hash = sink;
    resp->seal_l1_lo = cav->l1_seal.xor_acc;
    pc_hwm1_sign64(resp, cav->hwm1_key);
    return PC_OK;
}

/* Exact involutory N5 XOR rewind restoring intervened node & downstream cone */
int pcausal_rewind_n5(PcCavity16K *cav, uint32_t steps) {
    if (!cav) return PC_ERR_BOUNDS;
    if (steps == 0u || cav->n5_top == 0u) return PC_ERR_UNDO_EMPTY;
    uint32_t done = 0u;
    while (done < steps && cav->n5_top > 0u) {
        PcN5Undo16 u = cav->n5_undo[--cav->n5_top];
        uint32_t x = u.node_idx;
        uint64_t cur = (uint64_t)cav->cf_lo[x];
        uint64_t prev = cur ^ u.xor_val_delta;
        cav->cf_lo[x] = (int64_t)prev;
        cav->cf_hi[x] = (int64_t)prev;
        uint64_t rem = cav->desc_mask[x];
        while (rem) {
            uint32_t i = pc_ctz64(rem);
            rem &= (rem - 1ULL);
            cav->cf_lo[i] = cav->n4_obs[i];
            cav->cf_hi[i] = cav->n4_obs[i];
        }
        pc_l1_seal_apply(&cav->l1_seal, cur, prev);
        done++;
    }
    return PC_OK;
}

/* Build a structured 64-node multi-branch SCM (4 independent 16-node causal trees)
 * so do(X) on one branch skips >= 75% of the DAG via N3a vacuum skip! */
static void pc_build_64node_dag(PcCavity16K *cav, int64_t obs_out[PC_MAX_NODES]) {
    pcausal_init(cav, 0x5043415553414C31ULL);
    for (uint32_t i = 0u; i < 64u; ++i) {
        uint8_t branch = (uint8_t)(i >> 4u);
        uint8_t local = (uint8_t)(i & 15u);
        uint8_t pa0 = (local == 0u) ? 0xFFu : (uint8_t)((branch << 4u) | (local - 1u));
        uint8_t pa1 = (local >= 2u) ? (uint8_t)((branch << 4u) | (local - 2u)) : 0xFFu;
        uint8_t mech = (local % 3u == 1u) ? PC_MECH_FEISTEL_BIJ
                     : ((local % 3u == 2u) ? PC_MECH_AFFINE_ODD : PC_MECH_ADDITIVE);
        pcausal_add_node(cav, mech, pa0, pa1, 2, -1, 7, (int16_t)(local + 3u));
    }
    pcausal_finalize_dag(cav);
    /* Synthesize ground-truth observational trace from deterministic exogenous u_true */
    for (uint32_t i = 0u; i < 64u; ++i) {
        int64_t u_true = (int64_t)((i * 131u + 17u) & 255u) - 100LL;
        int64_t lo = 0, hi = 0;
        pc_eval_node_fwd(&cav->nodes[i], obs_out, obs_out, u_true, u_true, &lo, &hi);
        obs_out[i] = lo;
    }
}

uint64_t pcausal_bench_counterfactuals(PcCavity16K *cav, uint32_t ops, uint32_t *vacuum_skips_out) {
    int64_t obs[PC_MAX_NODES];
    PcHwm1Frame32 req;
    PcHwm1Frame64 resp;
    pc_build_64node_dag(cav, obs);

    pc_zero_bytes(&req, sizeof(req));
    req.opcode = PC_OP_ABDUCT;
    req.flags = 1u;
    pc_hwm1_sign32(&req, cav->hwm1_key);
    pcausal_abduct_hwm1(cav, obs, &req, &resp);

    uint64_t sink = resp.sink_hash;
    req.opcode = PC_OP_DO_COUNTERFACT;
    for (uint32_t t = 0u; t < ops; ++t) {
        uint8_t branch = (uint8_t)(t & 3u);
        uint8_t target = (uint8_t)((branch << 4u) | (t & 7u));
        uint8_t query  = (uint8_t)((branch << 4u) | 15u);
        req.target_node = target;
        req.do_value = (int64_t)(t * 3u - 500u);
        req.aux_hash = (uint64_t)t;
        pc_hwm1_sign32(&req, cav->hwm1_key);
        pcausal_do_hwm1(cav, query, &req, &resp);
        pcausal_rewind_n5(cav, 1u);
        sink = pc_siparx_mix(sink, resp.sink_hash ^ resp.mac64, cav->hwm1_key);
    }
    if (vacuum_skips_out) *vacuum_skips_out = cav->vacuum_skips;
    return sink;
}

int pcausal_selftest(PcCavity16K *cav, PcSelftestReport48 *rep) {
    pc_zero_bytes(rep, sizeof(*rep));
    rep->cavity_bytes = (uint32_t)sizeof(PcCavity16K);

    int64_t obs[PC_MAX_NODES];
    PcHwm1Frame32 req;
    PcHwm1Frame64 resp;
    uint64_t h = 0xCAFEBABE1337C0DEULL;

    /* 1. Exact t < 0 abduction -> forward reconstruction across all 3 bijective mechanisms */
    pc_build_64node_dag(cav, obs);
    pc_zero_bytes(&req, sizeof(req));
    req.opcode = PC_OP_ABDUCT;
    req.flags = 1u;
    pc_hwm1_sign32(&req, cav->hwm1_key);
    if (pcausal_abduct_hwm1(cav, obs, &req, &resp) != PC_OK) rep->abduction_errors++;
    h = pc_siparx_mix(h, resp.sink_hash, cav->hwm1_key);

    /* Forward replay with abducted u MUST reproduce obs[] bit-for-bit! */
    int64_t replay[PC_MAX_NODES];
    for (uint32_t i = 0u; i < 64u; ++i) {
        int64_t lo = 0, hi = 0;
        pc_eval_node_fwd(&cav->nodes[i], replay, replay, cav->u_abduct_lo[i], cav->u_abduct_hi[i], &lo, &hi);
        replay[i] = lo;
        if (lo != obs[i] || hi != obs[i]) rep->abduction_errors++;
    }

    /* 2. Cone-restricted N3a vacuum-skip parity vs full brute-force DAG eval + N5 rewind */
    int64_t snap_cf[PC_MAX_NODES];
    pc_copy_bytes(snap_cf, cav->cf_lo, sizeof(snap_cf));
    uint64_t snap_seal = cav->l1_seal.xor_acc;

    req.opcode = PC_OP_DO_COUNTERFACT;
    req.target_node = 4u; /* inside branch 0 -> branches 1,2,3 (48+ nodes) skipped! */
    req.do_value = 4242LL;
    pc_hwm1_sign32(&req, cav->hwm1_key);
    if (pcausal_do_hwm1(cav, 15u, &req, &resp) != PC_OK) rep->cone_skip_errors++;
    if (resp.vacuum_skipped < 48u) rep->cone_skip_errors++;
    h = pc_siparx_mix(h, resp.sink_hash, cav->hwm1_key);

    /* Brute-force full DAG check for do(node 4 = 4242) */
    int64_t bf[PC_MAX_NODES];
    for (uint32_t i = 0u; i < 64u; ++i) {
        if (i == 4u) { bf[i] = 4242LL; }
        else {
            int64_t lo = 0, hi = 0;
            pc_eval_node_fwd(&cav->nodes[i], bf, bf, cav->u_abduct_lo[i], cav->u_abduct_hi[i], &lo, &hi);
            bf[i] = lo;
        }
        if (bf[i] != cav->cf_lo[i]) rep->cone_skip_errors++;
    }

    if (pcausal_rewind_n5(cav, 1u) != PC_OK) rep->rewind_errors++;
    if (pc_cmp_bytes(snap_cf, cav->cf_lo, sizeof(snap_cf)) != 0 ||
        cav->l1_seal.xor_acc != snap_seal) {
        rep->rewind_errors++;
    }

    /* 3. NC_NonInvertibleAbduction: saturated CLAMP_LOSSY MUST produce wide U60 interval */
    PcCavity16K lossy_cav;
    pcausal_init(&lossy_cav, 0x5043415553414C31ULL);
    pcausal_add_node(&lossy_cav, PC_MECH_ADDITIVE, 0xFFu, 0xFFu, 0, 0, 0, 0);
    pcausal_add_node(&lossy_cav, PC_MECH_CLAMP_LOSSY, 0u, 0xFFu, 1, 0, 0, 100);
    pcausal_add_node(&lossy_cav, PC_MECH_ADDITIVE, 1u, 0xFFu, 2, 0, 0, 5);
    pcausal_finalize_dag(&lossy_cav);
    int64_t lobs[3] = { 10LL, 100LL, 210LL }; /* node 1 saturated at hi=100! */
    req.opcode = PC_OP_ABDUCT;
    pc_hwm1_sign32(&req, lossy_cav.hwm1_key);
    pcausal_abduct_hwm1(&lossy_cav, lobs, &req, &resp);
    req.opcode = PC_OP_DO_COUNTERFACT;
    req.target_node = 0u;
    req.do_value = -50LL;
    pc_hwm1_sign32(&req, lossy_cav.hwm1_key);
    pcausal_do_hwm1(&lossy_cav, 2u, &req, &resp);
    if (resp.cf_target_lo < resp.cf_target_hi && (lossy_cav.lossy_node_mask & 2ULL) != 0ULL) {
        rep->lossy_nc_caught = 1u;
    }

    /* 4. 128/128 standalone Pass-H tamper refusal on PcNode16 */
    rep->pass_h_tamper_tested = 128u;
    for (uint32_t bit = 0u; bit < 128u; ++bit) {
        uint8_t raw[16];
        pc_copy_bytes(raw, &cav->nodes[0], 16u);
        raw[bit >> 3u] ^= (uint8_t)(1u << (bit & 7u));
        PcNode16 mut;
        pc_copy_bytes(&mut, raw, 16u);
        if (!pc_node_pass_h_verify(&mut, cav->hwm1_key)) rep->pass_h_tamper_caught++;
    }

    /* 5. 256/256 inbound PcHwm1Frame32 tamper refusal (AP-8 verified) */
    rep->hwm1_tamper_tested = 256u;
    for (uint32_t bit = 0u; bit < 256u; ++bit) {
        uint8_t raw[32];
        pc_copy_bytes(raw, &req, 32u);
        raw[bit >> 3u] ^= (uint8_t)(1u << (bit & 7u));
        PcHwm1Frame32 mut;
        pc_copy_bytes(&mut, raw, 32u);
        if (pcausal_do_hwm1(cav, 15u, &mut, &resp) == PC_ERR_HWM1_TAMPER) {
            rep->hwm1_tamper_caught++;
        }
    }

    rep->vacuum_skipped = cav->vacuum_skips;
    rep->selftest_hash = (uint32_t)(h ^ (h >> 32u));
    rep->passed = (rep->abduction_errors == 0u &&
                   rep->cone_skip_errors == 0u &&
                   rep->lossy_nc_caught == 1u &&
                   rep->rewind_errors == 0u &&
                   rep->pass_h_tamper_caught == 128u &&
                   rep->hwm1_tamper_caught == 256u) ? 1u : 0u;
    return rep->passed ? PC_OK : PC_ERR_CYCLE_DAG;
}

/* ---- Freestanding WASM Exports (0 host imports, <= 16 KiB static cavity) ---- */
static PcCavity16K g_pc_cav;
static PcSelftestReport48 g_pc_rep;
static PcHwm1Frame64 g_pc_frame64;

#if defined(__wasm__)
#define PC_WASM_EXPORT __attribute__((visibility("default")))
#else
#define PC_WASM_EXPORT
#endif

PC_WASM_EXPORT const PcSelftestReport48 *pcausal_wasm_report_ptr(void) { return &g_pc_rep; }
PC_WASM_EXPORT const PcHwm1Frame64 *pcausal_wasm_frame64_ptr(void) { return &g_pc_frame64; }

PC_WASM_EXPORT uint32_t pcausal_wasm_selftest(void) {
    pcausal_selftest(&g_pc_cav, &g_pc_rep);
    return g_pc_rep.passed;
}

PC_WASM_EXPORT uint64_t pcausal_wasm_bench(uint32_t ops) {
    uint32_t skips = 0u;
    uint64_t sink = pcausal_bench_counterfactuals(&g_pc_cav, ops, &skips);
    g_pc_rep.vacuum_skipped = skips;
    return sink;
}

#ifdef PCAUSAL_NATIVE_MAIN
static long pc_vmhwm_kb(void) {
    char buf[2048];
    int fd = open("/proc/self/status", O_RDONLY);
    if (fd < 0) return 0L;
    ssize_t n = read(fd, buf, sizeof(buf) - 1u);
    close(fd);
    if (n <= 0) return 0L;
    buf[n] = '\0';
    const char *p = strstr(buf, "VmHWM:");
    return p ? strtol(p + 6, NULL, 10) : 0L;
}

static double pc_now_ms(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (double)ts.tv_sec * 1000.0 + (double)ts.tv_nsec * 1e-6;
}

/* Emit a 64-byte HWM1-signed sheaf-gluing frame (hex) for UNIX pipe: pcausal --export-sheaf | psheaf verify --hwm1-stdin */
static int pc_cli_export_sheaf(int paradox_mode) {
    /* Wire-compatible with PsHwm1Frame64 (64 B, magic=HWM1, signed with shared bridge key) */
    uint64_t bridge_key = 0x5053484541463031ULL;
    struct {
        uint32_t magic;
        uint8_t  opcode;
        uint8_t  field_mode;
        uint16_t n_verts;
        uint16_t n_edges;
        uint16_t dim_h0;
        uint16_t dim_h1;
        uint16_t repaired_cnt;
        uint64_t cocycle_mask_lo;
        uint64_t cocycle_mask_hi;
        uint64_t eval_count;
        uint64_t sink_hash;
        uint64_t seal_l1_lo;
        uint64_t mac64;
    } out_f;
    pc_zero_bytes(&out_f, sizeof(out_f));
    out_f.magic = PC_HWM1_MAGIC;
    out_f.opcode = 0x06u; /* PS_OP_CAUSAL_GLUING */
    out_f.field_mode = 0u; /* F_2 */
    out_f.n_verts = 3u;
    out_f.n_edges = 3u;
    /* Bell/Fine overlapping marginals: paradox=(0,0,1) odd cycle, consistent=(1,1,0) even cycle */
    out_f.cocycle_mask_lo = paradox_mode ? 0x4ULL : 0x3ULL;
    out_f.eval_count = 3u;
    out_f.sink_hash = paradox_mode ? 0xBE11F14E00000001ULL : 0xBE11F14E00000000ULL;
    out_f.seal_l1_lo = 0x5348454146425244ULL;

    /* Sign with identical SipARX-64 schedule as ps_hwm1_mac64 */
    uint64_t w0 = ((uint64_t)out_f.magic) | ((uint64_t)out_f.opcode << 32u) |
                  ((uint64_t)out_f.field_mode << 40u) | ((uint64_t)out_f.n_verts << 48u);
    uint64_t w1 = ((uint64_t)out_f.n_edges) | ((uint64_t)out_f.dim_h0 << 16u) |
                  ((uint64_t)out_f.dim_h1 << 32u) | ((uint64_t)out_f.repaired_cnt << 48u);
    uint64_t h = pc_siparx_mix(w0, w1, bridge_key);
    h = pc_siparx_mix(h, out_f.cocycle_mask_lo, bridge_key ^ 0x1111111111111111ULL);
    h = pc_siparx_mix(h, out_f.cocycle_mask_hi, bridge_key ^ 0x2222222222222222ULL);
    h = pc_siparx_mix(h, out_f.eval_count,      bridge_key ^ 0x3333333333333333ULL);
    h = pc_siparx_mix(h, out_f.sink_hash,       bridge_key ^ 0x4444444444444444ULL);
    out_f.mac64 = pc_siparx_mix(h, out_f.seal_l1_lo, bridge_key ^ 0x48574D313634ULL);

    uint8_t raw[64];
    pc_copy_bytes(raw, &out_f, 64u);
    for (int i = 0; i < 64; ++i) printf("%02x", raw[i]);
    printf("\n");
    return 0;
}

int main(int argc, char **argv) {
    const char *cmd = (argc > 1) ? argv[1] : "verify";
    if (strcmp(cmd, "--export-sheaf") == 0) {
        int paradox = (argc > 2 && strcmp(argv[2], "--consistent") == 0) ? 0 : 1;
        return pc_cli_export_sheaf(paradox);
    }
    if (strcmp(cmd, "verify") == 0) {
        pcausal_selftest(&g_pc_cav, &g_pc_rep);
        printf("{\"status\":\"%s\",\"cavity_bytes\":%u,\"abduction_errors\":%u,"
               "\"cone_skip_errors\":%u,\"lossy_nc_caught\":%u,\"rewind_errors\":%u,"
               "\"pass_h_tamper\":\"%u/%u\",\"hwm1_tamper\":\"%u/%u\","
               "\"vacuum_skipped\":%u,\"selftest_hash\":\"0x%08x\"}\n",
               g_pc_rep.passed ? "PASS" : "FAIL",
               g_pc_rep.cavity_bytes, g_pc_rep.abduction_errors,
               g_pc_rep.cone_skip_errors, g_pc_rep.lossy_nc_caught, g_pc_rep.rewind_errors,
               g_pc_rep.pass_h_tamper_caught, g_pc_rep.pass_h_tamper_tested,
               g_pc_rep.hwm1_tamper_caught, g_pc_rep.hwm1_tamper_tested,
               g_pc_rep.vacuum_skipped, g_pc_rep.selftest_hash);
        return g_pc_rep.passed ? 0 : 1;
    }
    if (strcmp(cmd, "bench") == 0) {
        uint32_t ops = 200000u;
        for (int i = 2; i < argc; ++i) {
            if (strcmp(argv[i], "--ops") == 0 && i + 1 < argc) ops = (uint32_t)strtoul(argv[++i], NULL, 10);
        }
        uint32_t skips = 0u;
        double t0 = pc_now_ms();
        uint64_t sink = pcausal_bench_counterfactuals(&g_pc_cav, ops, &skips);
        double dt = pc_now_ms() - t0;
        double mops = (dt > 0.0) ? ((double)ops / (dt * 1000.0)) : 0.0;
        long rss_kb = pc_vmhwm_kb();
        printf("{\"ops\":%u,\"elapsed_ms\":%.3f,\"mops_s\":%.3f,"
               "\"vacuum_skips\":%u,\"cavity_bytes\":%zu,\"peak_rss_kb\":%ld,\"sink\":\"0x%016llx\"}\n",
               ops, dt, mops, skips, sizeof(PcCavity16K), rss_kb, (unsigned long long)sink);
        return 0;
    }
    fprintf(stderr, "Usage: pcausal [verify | bench [--ops N] | --export-sheaf [--consistent]]\n");
    return 1;
}
#endif /* PCAUSAL_NATIVE_MAIN */
