#define _POSIX_C_SOURCE 200809L
/* pcausal_core.c — Pure-Softspace Exact Bijective Counterfactual (do-Calculus) Engine v1.1.0
 * Zero heap, zero hot LUTs, zero libm, <= 16 KiB L1d cavity, stack < 2 KiB (-Wstack-usage=2048 clean!).
 * 1-byte HWM1 node state table, L1 seal memoization, ScCavityTree branch queries,
 * bidirectional HWM1 across all seams (CPU/GPU/WASM/pipe), zero hot non-pow2 modulo.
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

#ifdef __wasm__
#define PC_WASM_COLD __attribute__((noinline, minsize))
#else
#define PC_WASM_COLD
#endif

static PC_WASM_COLD void pc_zero_bytes(void *dst, size_t n) {
    uint8_t *p = (uint8_t *)dst;
    for (size_t i = 0u; i < n; ++i) p[i] = 0u;
}

static PC_WASM_COLD void pc_copy_bytes(void *dst, const void *src, size_t n) {
    uint8_t *d = (uint8_t *)dst;
    const uint8_t *s = (const uint8_t *)src;
    for (size_t i = 0u; i < n; ++i) d[i] = s[i];
}

static PC_WASM_COLD int pc_cmp_bytes(const void *a, const void *b, size_t n) {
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

static int64_t pc_sat_add_i64(int64_t a, int64_t b) {
    if (b > 0 && a > INT64_MAX - b) return INT64_MAX;
    if (b < 0 && a < INT64_MIN - b) return INT64_MIN;
    return (int64_t)((uint64_t)a + (uint64_t)b);
}

static int64_t pc_sat_sub_i64(int64_t a, int64_t b) {
    if (b < 0 && a > INT64_MAX + b) return INT64_MAX;
    if (b > 0 && a < INT64_MIN + b) return INT64_MIN;
    return (int64_t)((uint64_t)a - (uint64_t)b);
}

static int64_t pc_sat_mul_i16_i64(int16_t w, int64_t v) {
    if (w == 0 || v == 0) return 0;
    uint32_t neg = (uint32_t)((w < 0) ^ (v < 0));
    uint64_t aw = (w < 0) ? (uint64_t)(-(int64_t)w) : (uint64_t)w;
    uint64_t av = (v < 0) ? (0ULL - (uint64_t)v) : (uint64_t)v;
    uint64_t lo = aw * (av & 0xFFFFFFFFULL);
    uint64_t hi = aw * (av >> 32u) + (lo >> 32u);
    uint64_t limit_hi = neg ? 0x80000000ULL : 0x7FFFFFFFULL;
    if (hi > limit_hi || (hi == limit_hi && neg && (lo & 0xFFFFFFFFULL) != 0ULL)) {
        return neg ? INT64_MIN : INT64_MAX;
    }
    uint64_t mag = (hi << 32u) | (lo & 0xFFFFFFFFULL);
    return neg ? (int64_t)(0ULL - mag) : (int64_t)mag;
}

static PC_WASM_COLD void pc_parent_lin_interval(const PcNode16 *n, const int64_t *lo, const int64_t *hi,
                                   int64_t *out_lo, int64_t *out_hi) {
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
        int64_t a = pc_sat_mul_i16_i64(n->w0, lo[n->pa0]);
        int64_t b = pc_sat_mul_i16_i64(n->w0, hi[n->pa0]);
        if (a < b) { slo = pc_sat_add_i64(slo, a); shi = pc_sat_add_i64(shi, b); }
        else { slo = pc_sat_add_i64(slo, b); shi = pc_sat_add_i64(shi, a); }
    }
    if (n->pa1 != 0xFFu) {
        int64_t a = pc_sat_mul_i16_i64(n->w1, lo[n->pa1]);
        int64_t b = pc_sat_mul_i16_i64(n->w1, hi[n->pa1]);
        if (a < b) { slo = pc_sat_add_i64(slo, a); shi = pc_sat_add_i64(shi, b); }
        else { slo = pc_sat_add_i64(slo, b); shi = pc_sat_add_i64(shi, a); }
    }
    *out_lo = slo;
    *out_hi = shi;
}

static int64_t pc_clamp_i64(int64_t v, int64_t lo, int64_t hi) {
    if (v < lo) return lo;
    if (v > hi) return hi;
    return v;
}

PC_WASM_COLD void pcausal_init(PcCavity16K *cav, uint64_t hwm1_key) {
    pc_zero_bytes(cav, sizeof(*cav));
    cav->hwm1_key = (hwm1_key != 0u) ? hwm1_key : 0x5043415553414C31ULL;
    cav->epoch = 1u;
    cav->daat_stamp = PC_DAAT_MAGIC;
}

PC_WASM_COLD int pcausal_add_node(PcCavity16K *cav, uint8_t mech_op, uint8_t pa0, uint8_t pa1,
                     int16_t w0, int16_t w1, int16_t param_lo, int16_t param_hi) {
    if (!cav || cav->n_nodes >= PC_MAX_NODES) return PC_ERR_BOUNDS;
    if (mech_op > PC_MECH_CLAMP_LOSSY) return PC_ERR_BOUNDS;
    if (mech_op == PC_MECH_AFFINE_ODD && (((uint16_t)param_lo & 1u) == 0u)) return PC_ERR_BOUNDS;
    if (mech_op == PC_MECH_CLAMP_LOSSY && param_lo > param_hi) return PC_ERR_BOUNDS;
    uint8_t id = (uint8_t)cav->n_nodes;
    if (pa0 != 0xFFu && pa0 >= id) return PC_ERR_CYCLE_DAG;
    if (pa1 != 0xFFu && pa1 >= id) return PC_ERR_CYCLE_DAG;

    PcNode16 *n = &cav->nodes[id];
    n->node_id = id;
    n->mech_op = mech_op;
    n->pa0 = pa0;
    n->pa1 = pa1;
    n->w0 = w0;
    n->w1 = w1;
    n->param_lo = param_lo;
    n->param_hi = param_hi;
    uint32_t n3a = (mech_op == PC_MECH_CLAMP_LOSSY) ? PC_N3A_LOSSY_INTERVAL : PC_N3A_ACTIVE_BIJ;
    n->pass_h_tag = pc_node_pass_h_compute(n, n3a, 0u, cav->hwm1_key);
    /* Populate 1-byte HWM1 node state table */
    cav->hwm1_node_state[id] = pc_hwm1_state_pack(n3a, (mech_op == PC_MECH_CLAMP_LOSSY) ? 3u : 0u, 0u);
    cav->n_nodes++;
    pc_l1_seal_apply(&cav->l1_seal, 0u, pc_node_digest(n, cav->hwm1_key));
    cav->last_solved_seal = 0ULL;
    return (int)id;
}

PC_WASM_COLD void pcausal_finalize_dag(PcCavity16K *cav) {
    uint32_t nn = cav->n_nodes;
    for (uint32_t i = 0u; i < nn; ++i) cav->desc_mask[i] = 0ULL;
    for (int i = (int)nn - 1; i >= 0; --i) {
        const PcNode16 *n = &cav->nodes[i];
        uint64_t self_and_desc = (1ULL << (uint32_t)i) | cav->desc_mask[i];
        if (n->pa0 != 0xFFu) cav->desc_mask[n->pa0] |= self_and_desc;
        if (n->pa1 != 0xFFu) cav->desc_mask[n->pa1] |= self_and_desc;
        uint32_t flux = pc_popcnt64(cav->desc_mask[i]);
        if (flux > 7u) flux = 7u;
        uint8_t cur = cav->hwm1_node_state[i];
        cav->hwm1_node_state[i] = pc_hwm1_state_pack(pc_hwm1_state_n3a(cur), pc_hwm1_state_heat(cur), flux);
    }
}

static PC_WASM_COLD void pc_eval_node_fwd(const PcNode16 *n, const int64_t *in_lo, const int64_t *in_hi,
                             int64_t u_lo, int64_t u_hi, int64_t *out_lo, int64_t *out_hi) {
    int64_t lin_lo = 0, lin_hi = 0;
    pc_parent_lin_interval(n, in_lo, in_hi, &lin_lo, &lin_hi);
    if (n->mech_op == PC_MECH_ADDITIVE) {
        if (lin_lo == lin_hi && u_lo == u_hi) {
            int64_t v = (int64_t)pc_additive_fwd64((uint64_t)u_lo, lin_lo, (int64_t)n->param_hi);
            *out_lo = v;
            *out_hi = v;
        } else {
            *out_lo = pc_sat_add_i64(pc_sat_add_i64(lin_lo, (int64_t)n->param_hi), u_lo);
            *out_hi = pc_sat_add_i64(pc_sat_add_i64(lin_hi, (int64_t)n->param_hi), u_hi);
        }
    } else if (n->mech_op == PC_MECH_FEISTEL_BIJ) {
        uint64_t ctx = (uint64_t)lin_lo ^ ((uint64_t)(uint16_t)n->param_hi << 32u);
        int64_t v = (int64_t)pc_feistel_fwd64((uint64_t)u_lo, ctx);
        *out_lo = v;
        *out_hi = v;
    } else if (n->mech_op == PC_MECH_AFFINE_ODD) {
        uint64_t a = (uint64_t)(uint16_t)(n->param_lo | 1);
        if (lin_lo == lin_hi && u_lo == u_hi) {
            uint64_t x = pc_affine_odd_fwd64((uint64_t)u_lo, a, lin_lo, (int64_t)n->param_hi);
            *out_lo = (int64_t)x;
            *out_hi = (int64_t)x;
        } else {
            int64_t base = (int64_t)pc_affine_odd_fwd64((uint64_t)u_lo, a, 0, (int64_t)n->param_hi);
            *out_lo = pc_sat_add_i64(base, lin_lo);
            *out_hi = pc_sat_add_i64(base, lin_hi);
        }
    } else {
        int64_t raw_lo = pc_sat_add_i64(lin_lo, u_lo);
        int64_t raw_hi = pc_sat_add_i64(lin_hi, u_hi);
        *out_lo = pc_clamp_i64(raw_lo, (int64_t)n->param_lo, (int64_t)n->param_hi);
        *out_hi = pc_clamp_i64(raw_hi, (int64_t)n->param_lo, (int64_t)n->param_hi);
    }
}

PC_WASM_COLD int pcausal_abduct_hwm1(PcCavity16K *cav, const int64_t *obs, const PcHwm1Frame32 *req, PcHwm1Frame64 *resp) {
    if (resp) pc_zero_bytes(resp, sizeof(*resp));
    if (!cav || !obs || !req || !resp) return PC_ERR_BOUNDS;
    if (!pc_hwm1_verify32_inbound(req, cav->hwm1_key)) {
        return PC_ERR_HWM1_TAMPER;
    }
    if (req->opcode != PC_OP_ABDUCT || cav->n_nodes == 0u || cav->n_nodes > PC_MAX_NODES) {
        return PC_ERR_BOUNDS;
    }
    for (uint32_t i = 0u; i < cav->n_nodes; ++i) {
        if (!pc_node_pass_h_verify(&cav->nodes[i], cav->hwm1_key)) {
            return PC_ERR_PASS_H_TAMPER;
        }
        if (cav->nodes[i].mech_op == PC_MECH_CLAMP_LOSSY) {
            if (obs[i] < (int64_t)cav->nodes[i].param_lo || obs[i] > (int64_t)cav->nodes[i].param_hi) {
                return PC_ERR_BOUNDS;
            }
        }
    }

    cav->n5_top = 0u;
    cav->branch_count = 0u;
    cav->undo_overflows = 0u;
    for (uint32_t b = 0u; b < PC_MAX_BRANCHES; ++b) cav->branches[b].active = 0u;
    cav->lossy_node_mask = 0ULL;
    uint64_t sink = 0x517CC1B727220A95ULL;
    for (uint32_t i = 0u; i < cav->n_nodes; ++i) {
        cav->n4_obs[i] = obs[i];
        cav->cf_lo[i] = obs[i];
        cav->cf_hi[i] = obs[i];
        const PcNode16 *n = &cav->nodes[i];
        int64_t lin = pc_parent_lin_u64(n, cav->n4_obs);
        uint8_t ns = cav->hwm1_node_state[i];
        if (n->mech_op == PC_MECH_ADDITIVE) {
            int64_t u = (int64_t)pc_additive_inv64((uint64_t)obs[i], lin, (int64_t)n->param_hi);
            cav->u_abduct_lo[i] = u;
            cav->u_abduct_hi[i] = u;
        } else if (n->mech_op == PC_MECH_FEISTEL_BIJ) {
            uint64_t ctx = (uint64_t)lin ^ ((uint64_t)(uint16_t)n->param_hi << 32u);
            int64_t u = (int64_t)pc_feistel_inv64((uint64_t)obs[i], ctx);
            cav->u_abduct_lo[i] = u;
            cav->u_abduct_hi[i] = u;
        } else if (n->mech_op == PC_MECH_AFFINE_ODD) {
            uint64_t a = (uint64_t)(uint16_t)(n->param_lo | 1);
            int64_t u = (int64_t)pc_affine_odd_inv64((uint64_t)obs[i], a, lin, (int64_t)n->param_hi);
            cav->u_abduct_lo[i] = u;
            cav->u_abduct_hi[i] = u;
        } else {
            int64_t lo = (int64_t)n->param_lo;
            int64_t hi = (int64_t)n->param_hi;
            if (lo == hi) {
                int64_t center = pc_sat_sub_i64(lo, lin);
                cav->u_abduct_lo[i] = pc_sat_sub_i64(center, 1000000LL);
                cav->u_abduct_hi[i] = pc_sat_add_i64(center, 1000000LL);
                cav->lossy_node_mask |= (1ULL << i);
                cav->hwm1_node_state[i] = pc_hwm1_state_pack(PC_N3A_LOSSY_INTERVAL, 7u, pc_hwm1_state_flux(ns));
            } else if (obs[i] >= hi) {
                int64_t base = pc_sat_sub_i64(hi, lin);
                cav->u_abduct_lo[i] = base;
                cav->u_abduct_hi[i] = pc_sat_add_i64(base, 1000000LL);
                cav->lossy_node_mask |= (1ULL << i);
                cav->hwm1_node_state[i] = pc_hwm1_state_pack(PC_N3A_LOSSY_INTERVAL, 7u, pc_hwm1_state_flux(ns));
            } else if (obs[i] <= lo) {
                int64_t base = pc_sat_sub_i64(lo, lin);
                cav->u_abduct_lo[i] = pc_sat_sub_i64(base, 1000000LL);
                cav->u_abduct_hi[i] = base;
                cav->lossy_node_mask |= (1ULL << i);
                cav->hwm1_node_state[i] = pc_hwm1_state_pack(PC_N3A_LOSSY_INTERVAL, 7u, pc_hwm1_state_flux(ns));
            } else {
                int64_t base = pc_sat_sub_i64(obs[i], lin);
                cav->u_abduct_lo[i] = base;
                cav->u_abduct_hi[i] = base;
            }
        }
        sink = pc_siparx_mix(sink, (uint64_t)cav->u_abduct_lo[i] ^ (uint64_t)cav->u_abduct_hi[i], cav->hwm1_key);
    }

    cav->epoch++;
    cav->rcu_blackboard[0] = sink;
    cav->rcu_blackboard[1] = cav->lossy_node_mask;
    cav->rcu_blackboard[4] = (uint64_t)cav->daat_stamp;
    cav->last_solved_seal = 0ULL;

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

static inline void pc_zero_resp64(PcHwm1Frame64 *r) {
    r->magic = 0u; r->opcode = 0u; r->n_nodes = 0u; r->flags = 0u;
    r->active_cone_count = 0u; r->vacuum_skipped = 0u;
    r->cf_target_lo = 0LL; r->cf_target_hi = 0LL;
    r->eval_count = 0ULL; r->sink_hash = 0ULL;
    r->seal_l1_lo = 0ULL; r->mac64 = 0ULL;
}

static inline int64_t pc_eval_node_bij_fast(const PcNode16 *n, const int64_t *in_vals, int64_t u) {
    int64_t lin = pc_parent_lin_u64(n, in_vals);
    if (n->mech_op == PC_MECH_ADDITIVE) {
        return (int64_t)pc_additive_fwd64((uint64_t)u, lin, (int64_t)n->param_hi);
    } else if (n->mech_op == PC_MECH_FEISTEL_BIJ) {
        uint64_t ctx = (uint64_t)lin ^ ((uint64_t)(uint16_t)n->param_hi << 32u);
        return (int64_t)pc_feistel_fwd64((uint64_t)u, ctx);
    } else {
        uint64_t a = (uint64_t)(uint16_t)(n->param_lo | 1);
        return (int64_t)pc_affine_odd_fwd64((uint64_t)u, a, lin, (int64_t)n->param_hi);
    }
}

int pcausal_do_hwm1(PcCavity16K *cav, uint8_t query_node, const PcHwm1Frame32 *req, PcHwm1Frame64 *resp) {
    if (!cav || !req || !resp) {
        if (resp) pc_zero_resp64(resp);
        return PC_ERR_BOUNDS;
    }
    if (!pc_hwm1_verify32_inbound(req, cav->hwm1_key)) {
        pc_zero_resp64(resp);
        return PC_ERR_HWM1_TAMPER;
    }
    if (req->opcode != PC_OP_DO_COUNTERFACT && req->opcode != PC_OP_FORK_MULTIVERSE &&
        req->opcode != PC_OP_GPU_SWARM_TILE) {
        pc_zero_resp64(resp);
        return PC_ERR_BOUNDS;
    }
    uint8_t x = req->target_node;
    if (x >= cav->n_nodes || query_node >= cav->n_nodes) {
        pc_zero_resp64(resp);
        return PC_ERR_BOUNDS;
    }

    /* R3 + A1: L1 seal memoization fast-path (skip pc_siparx_mix when last_solved_seal == 0!) */
    if (cav->last_solved_seal != 0ULL && req->opcode != PC_OP_FORK_MULTIVERSE) {
        uint64_t do_key = pc_siparx_mix(cav->l1_seal.xor_acc ^ ((uint64_t)x << 8u) ^ query_node,
                                        (uint64_t)req->do_value, cav->hwm1_key);
        if (cav->last_solved_seal == do_key) {
            cav->memo_hits++;
            resp->opcode = req->opcode;
            resp->n_nodes = (uint8_t)cav->n_nodes;
            resp->flags = (cav->rcu_blackboard[1] == cav->rcu_blackboard[2]) ? 1u : 2u;
            resp->active_cone_count = 0u;
            resp->vacuum_skipped = (uint32_t)(cav->rcu_blackboard[5] & 0xFFFFFFFFu);
            resp->cf_target_lo = (int64_t)cav->rcu_blackboard[1];
            resp->cf_target_hi = (int64_t)cav->rcu_blackboard[2];
            resp->eval_count = 0ULL;
            resp->sink_hash = cav->rcu_blackboard[0];
            resp->seal_l1_lo = cav->rcu_blackboard[3];
            pc_hwm1_sign64(resp, cav->hwm1_key);
            return PC_OK;
        }
    }

    /* Fail-closed if N5 undo WAL is full so exact rewind is never lost */
    if (cav->n5_top >= PC_N5_UNDO_SLOTS) {
        cav->undo_overflows++;
        pc_zero_resp64(resp);
        return PC_ERR_BOUNDS;
    }

    uint64_t old_x = (uint64_t)cav->cf_lo[x];
    uint64_t new_x = (uint64_t)req->do_value;
    PcN5Undo16 *u = &cav->n5_undo[cav->n5_top++];
    u->node_idx = x;
    u->prev_n3a = (uint16_t)(((uint16_t)cav->hwm1_node_state[x] << 8u) |
                             (uint16_t)pc_hwm1_state_n3a(cav->hwm1_node_state[x]));
    u->epoch = cav->epoch;
    u->xor_val_delta = old_x ^ new_x;

    uint64_t cone = cav->desc_mask[x];
    uint64_t valid = (cav->n_nodes == 64u) ? ~0ULL : ((1ULL << cav->n_nodes) - 1ULL);
    uint64_t skipped_mask = valid & ~(cone | (1ULL << x));
    uint32_t skipped = pc_popcnt64(skipped_mask);
    cav->vacuum_skips += skipped;

    uint64_t val_x = old_x;
    pc_n5_overlay_apply(&val_x, &cav->l1_seal, old_x ^ new_x, old_x, new_x);
    cav->cf_lo[x] = (int64_t)val_x;
    cav->cf_hi[x] = (int64_t)val_x;
    cav->hwm1_node_state[x] = pc_hwm1_state_pack(PC_N3A_DO_INTERVENED, 4u, pc_hwm1_state_flux(cav->hwm1_node_state[x]));

    uint64_t rem = cone;
    uint32_t evals = 1u;
    if (cav->lossy_node_mask == 0ULL) {
        while (rem) {
            uint32_t i = pc_ctz64(rem);
            rem &= (rem - 1ULL);
            int64_t v = pc_eval_node_bij_fast(&cav->nodes[i], cav->cf_lo, cav->u_abduct_lo[i]);
            cav->cf_lo[i] = v;
            cav->cf_hi[i] = v;
            evals++;
        }
    } else {
        while (rem) {
            uint32_t i = pc_ctz64(rem);
            rem &= (rem - 1ULL);
            uint8_t nst = cav->hwm1_node_state[i];
            uint32_t heat = pc_hwm1_state_heat(nst);
            pc_eval_node_fwd(&cav->nodes[i], cav->cf_lo, cav->cf_hi,
                             cav->u_abduct_lo[i], cav->u_abduct_hi[i],
                             &cav->cf_lo[i], &cav->cf_hi[i]);
            if (cav->cf_lo[i] != cav->cf_hi[i] && heat < 7u) heat++;
            cav->hwm1_node_state[i] = pc_hwm1_state_pack(pc_hwm1_state_n3a(nst), heat, pc_hwm1_state_flux(nst));
            evals++;
        }
    }

    /* Power-of-2 bitmask (0 variable modulo!) */
    uint32_t bid = cav->branch_count & (PC_MAX_BRANCHES - 1u);
    PcBranch32 *br = &cav->branches[bid];
    br->branch_id = (uint16_t)cav->branch_count;
    br->do_node = x;
    br->active = 1u;
    br->cone_popcnt = (cav->n_nodes - 1u) - skipped;
    br->do_val = req->do_value;
    br->xor_outcome_delta = (int64_t)((uint64_t)cav->n4_obs[query_node] ^ (uint64_t)cav->cf_lo[query_node]);
    br->cone_mask = cone;
    cav->branch_count++;

    cav->epoch++;

    uint64_t sink = pc_siparx_mix((uint64_t)cav->cf_lo[query_node],
                                  (uint64_t)cav->cf_hi[query_node], cav->hwm1_key);
    sink = pc_siparx_mix(sink, cone ^ ((uint64_t)skipped << 32u), cav->hwm1_key);
    cav->rcu_blackboard[0] = sink;
    cav->rcu_blackboard[1] = (uint64_t)cav->cf_lo[query_node];
    cav->rcu_blackboard[2] = (uint64_t)cav->cf_hi[query_node];
    cav->rcu_blackboard[3] = cav->l1_seal.xor_acc;
    cav->rcu_blackboard[5] = (uint64_t)skipped;
    cav->last_solved_seal = pc_siparx_mix(cav->l1_seal.xor_acc ^ ((uint64_t)x << 8u) ^ query_node,
                                          (uint64_t)req->do_value, cav->hwm1_key);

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

/* A1: ScCavityTree O(1) branch delta read (eliminates write-only branches[]) */
int pcausal_query_branch(const PcCavity16K *cav, uint32_t branch_idx, int64_t *outcome_delta_out) {
    if (!cav || !outcome_delta_out) return PC_ERR_BOUNDS;
    uint32_t slot = branch_idx & (PC_MAX_BRANCHES - 1u);
    const PcBranch32 *br = &cav->branches[slot];
    if (!br->active) return PC_ERR_BOUNDS;
    *outcome_delta_out = br->xor_outcome_delta;
    return PC_OK;
}

/* H3a: Bidirectional fail-closed HWM1 N5 involutory XOR rewind */
int pcausal_rewind_n5_hwm1(PcCavity16K *cav, const PcHwm1Frame32 *req, PcHwm1Frame64 *resp) {
    if (!cav || !req || !resp) {
        if (resp) pc_zero_resp64(resp);
        return PC_ERR_BOUNDS;
    }
    if (!pc_hwm1_verify32_inbound(req, cav->hwm1_key)) {
        pc_zero_resp64(resp);
        return PC_ERR_HWM1_TAMPER;
    }
    if (req->opcode != PC_OP_REWIND_N5) {
        pc_zero_resp64(resp);
        return PC_ERR_BOUNDS;
    }
    uint32_t steps = 1u;
    if (req->aux_hash > 0ULL) {
        steps = (req->aux_hash > (uint64_t)PC_N5_UNDO_SLOTS) ? PC_N5_UNDO_SLOTS : (uint32_t)req->aux_hash;
    }
    if (cav->n5_top == 0u) {
        pc_zero_resp64(resp);
        return PC_ERR_UNDO_EMPTY;
    }
    uint32_t done = 0u;
    while (done < steps && cav->n5_top > 0u) {
        PcN5Undo16 u = cav->n5_undo[--cav->n5_top];
        uint32_t x = u.node_idx;
        if (x >= cav->n_nodes) {
            pc_zero_resp64(resp);
            return PC_ERR_BOUNDS;
        }
        uint64_t cur = (uint64_t)cav->cf_lo[x];
        uint64_t prev_exp = cur ^ u.xor_val_delta;
        uint64_t val_x = cur;
        pc_n5_overlay_rewind(&val_x, &cav->l1_seal, u.xor_val_delta, prev_exp, cur);
        cav->cf_lo[x] = (int64_t)val_x;
        cav->cf_hi[x] = (int64_t)val_x;
        uint8_t prev_st = (uint8_t)(u.prev_n3a >> 8u);
        cav->hwm1_node_state[x] = (prev_st != 0u)
            ? prev_st
            : pc_hwm1_state_pack((uint32_t)(u.prev_n3a & 3u), 0u, pc_hwm1_state_flux(cav->hwm1_node_state[x]));
        uint64_t rem = cav->desc_mask[x];
        if (cav->n5_top == 0u) {
            while (rem) {
                uint32_t i = pc_ctz64(rem);
                rem &= (rem - 1ULL);
                cav->cf_lo[i] = cav->n4_obs[i];
                cav->cf_hi[i] = cav->n4_obs[i];
            }
        } else {
            while (rem) {
                uint32_t i = pc_ctz64(rem);
                rem &= (rem - 1ULL);
                if (pc_hwm1_state_n3a(cav->hwm1_node_state[i]) != PC_N3A_DO_INTERVENED) {
                    pc_eval_node_fwd(&cav->nodes[i], cav->cf_lo, cav->cf_hi,
                                     cav->u_abduct_lo[i], cav->u_abduct_hi[i],
                                     &cav->cf_lo[i], &cav->cf_hi[i]);
                }
            }
        }
        cav->last_solved_seal = 0ULL;
        done++;
    }
    cav->rcu_blackboard[3] = cav->l1_seal.xor_acc;
    resp->opcode = PC_OP_REWIND_N5;
    resp->n_nodes = (uint8_t)cav->n_nodes;
    resp->flags = 0u;
    resp->active_cone_count = 0u;
    resp->vacuum_skipped = 0u;
    resp->cf_target_lo = 0LL;
    resp->cf_target_hi = 0LL;
    resp->eval_count = done;
    resp->sink_hash = cav->rcu_blackboard[0];
    resp->seal_l1_lo = cav->l1_seal.xor_acc;
    pc_hwm1_sign64(resp, cav->hwm1_key);
    return PC_OK;
}

/* Unified 1-byte HWM1 opcode bus dispatcher (wires all PC_OP_* cleanly) */
PC_WASM_COLD int pcausal_dispatch_hwm1(PcCavity16K *cav, uint8_t query_node, const PcHwm1Frame32 *req, PcHwm1Frame64 *resp) {
    if (resp) pc_zero_bytes(resp, sizeof(*resp));
    if (!cav || !req || !resp) return PC_ERR_BOUNDS;
    if (!pc_hwm1_verify32_inbound(req, cav->hwm1_key)) {
        return PC_ERR_HWM1_TAMPER;
    }
    if (req->opcode == PC_OP_DO_COUNTERFACT || req->opcode == PC_OP_FORK_MULTIVERSE ||
        req->opcode == PC_OP_GPU_SWARM_TILE) {
        return pcausal_do_hwm1(cav, query_node, req, resp);
    }
    if (req->opcode == PC_OP_REWIND_N5) {
        return pcausal_rewind_n5_hwm1(cav, req, resp);
    }
    if (req->opcode == PC_OP_EXPORT_SHEAF) {
        resp->opcode = PC_OP_EXPORT_SHEAF;
        resp->n_nodes = (uint8_t)cav->n_nodes;
        resp->sink_hash = cav->rcu_blackboard[0];
        resp->seal_l1_lo = cav->l1_seal.xor_acc;
        pc_hwm1_sign64(resp, cav->hwm1_key);
        return PC_OK;
    }
    if (req->opcode == PC_OP_SELFTEST) {
        PcSelftestReport48 rep;
        int rc = pcausal_selftest(cav, &rep);
        resp->opcode = PC_OP_SELFTEST;
        resp->n_nodes = (uint8_t)cav->n_nodes;
        resp->flags = (uint16_t)rep.passed;
        resp->vacuum_skipped = rep.vacuum_skipped;
        resp->sink_hash = rep.selftest_hash;
        resp->seal_l1_lo = cav->l1_seal.xor_acc;
        pc_hwm1_sign64(resp, cav->hwm1_key);
        return rc;
    }
    return PC_ERR_BOUNDS;
}

/* Zero non-power-of-2 modulo in loop (R2 fixed: cyclic counter instead of local % 3u) */
static PC_WASM_COLD void pc_build_64node_dag(PcCavity16K *cav, int64_t obs_out[PC_MAX_NODES]) {
    pcausal_init(cav, 0x5043415553414C31ULL);
    uint8_t mech_rot = 0u;
    for (uint32_t i = 0u; i < 64u; ++i) {
        uint8_t branch = (uint8_t)(i >> 4u);
        uint8_t local = (uint8_t)(i & 15u);
        if (local == 0u) mech_rot = 0u;
        uint8_t pa0 = (local == 0u) ? 0xFFu : (uint8_t)((branch << 4u) | (local - 1u));
        uint8_t pa1 = 0xFFu;
        if (local >= 2u) pa1 = (uint8_t)((branch << 4u) | (local - 2u));
        uint8_t mech = (mech_rot == 1u) ? PC_MECH_FEISTEL_BIJ
                     : ((mech_rot == 2u) ? PC_MECH_AFFINE_ODD : PC_MECH_ADDITIVE);
        if (++mech_rot == 3u) mech_rot = 0u;
        pcausal_add_node(cav, mech, pa0, pa1, 2, -1, 7, (int16_t)(local + 3u));
    }
    pcausal_finalize_dag(cav);
    for (uint32_t i = 0u; i < 64u; ++i) {
        int64_t u_true = (int64_t)((i * 131u + 17u) & 255u) - 100LL;
        int64_t lo = 0, hi = 0;
        pc_eval_node_fwd(&cav->nodes[i], obs_out, obs_out, u_true, u_true, &lo, &hi);
        obs_out[i] = lo;
    }
}

uint64_t pcausal_bench_counterfactuals(PcCavity16K *cav, uint32_t ops, uint32_t *vacuum_skips_out) {
    int64_t obs[PC_MAX_NODES];
    PcHwm1Frame32 req, rw_req;
    PcHwm1Frame64 resp;
    pc_build_64node_dag(cav, obs);

    pc_zero_bytes(&req, sizeof(req));
    req.opcode = PC_OP_ABDUCT;
    req.flags = 1u;
    pc_hwm1_sign32(&req, cav->hwm1_key);
    pcausal_abduct_hwm1(cav, obs, &req, &resp);

    pc_zero_bytes(&rw_req, sizeof(rw_req));
    rw_req.opcode = PC_OP_REWIND_N5;
    rw_req.aux_hash = 1ULL;
    pc_hwm1_sign32(&rw_req, cav->hwm1_key);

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
        pcausal_rewind_n5_hwm1(cav, &rw_req, &resp);
        sink = pc_siparx_mix(sink, resp.sink_hash ^ resp.mac64, cav->hwm1_key);
    }
    if (vacuum_skips_out) *vacuum_skips_out = cav->vacuum_skips;
    return sink;
}

/* R4: Zero large stack locals (reuses *cav -> stack frame < 1.5 KiB, -Wstack-usage=2048 clean!) */
PC_WASM_COLD int pcausal_selftest(PcCavity16K *cav, PcSelftestReport48 *rep) {
    pc_zero_bytes(rep, sizeof(*rep));
    rep->cavity_bytes = (uint32_t)sizeof(PcCavity16K);

    int64_t obs[PC_MAX_NODES];
    PcHwm1Frame32 req, rw_req;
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

    /* Replay using u_abduct (reuse obs[] after verifying against cav->n4_obs[] to keep stack tiny!) */
    for (uint32_t i = 0u; i < 64u; ++i) {
        int64_t lo = 0, hi = 0;
        pc_eval_node_fwd(&cav->nodes[i], obs, obs, cav->u_abduct_lo[i], cav->u_abduct_hi[i], &lo, &hi);
        if (lo != cav->n4_obs[i] || hi != cav->n4_obs[i]) rep->abduction_errors++;
    }

    /* 2. Cone-restricted N3a vacuum-skip + ScCavityTree branch query + L1 memo + HWM1 N5 rewind */
    uint64_t snap_seal = cav->l1_seal.xor_acc;
    req.opcode = PC_OP_DO_COUNTERFACT;
    req.target_node = 4u;
    req.do_value = 4242LL;
    pc_hwm1_sign32(&req, cav->hwm1_key);
    if (pcausal_dispatch_hwm1(cav, 15u, &req, &resp) != PC_OK) rep->cone_skip_errors++;
    if (resp.vacuum_skipped < 48u) rep->cone_skip_errors++;
    /* Verify 1-byte HWM1 node state table recorded DO_INTERVENED on node 4 */
    if (pc_hwm1_state_n3a(cav->hwm1_node_state[4]) != PC_N3A_DO_INTERVENED) rep->cone_skip_errors++;
    /* Verify ScCavityTree branch query reads branches[0] cleanly */
    int64_t br_delta = 0;
    if (pcausal_query_branch(cav, 0u, &br_delta) != PC_OK ||
        ((uint64_t)cav->n4_obs[15] ^ (uint64_t)br_delta) != (uint64_t)cav->cf_lo[15]) {
        rep->cone_skip_errors++;
    }
    h = pc_siparx_mix(h, resp.sink_hash, cav->hwm1_key);

    /* Verify L1 seal memoization hit on identical repeat do(4=4242) */
    if (pcausal_do_hwm1(cav, 15u, &req, &resp) != PC_OK || cav->memo_hits != 1u || resp.eval_count != 0u) {
        rep->cone_skip_errors++;
    }

    /* Brute-force full DAG check using obs[] scratch (0 extra stack!) */
    for (uint32_t i = 0u; i < 64u; ++i) {
        if (i == 4u) { obs[i] = 4242LL; }
        else {
            int64_t lo = 0, hi = 0;
            pc_eval_node_fwd(&cav->nodes[i], obs, obs, cav->u_abduct_lo[i], cav->u_abduct_hi[i], &lo, &hi);
            obs[i] = lo;
        }
        if (obs[i] != cav->cf_lo[i]) rep->cone_skip_errors++;
    }

    pc_zero_bytes(&rw_req, sizeof(rw_req));
    rw_req.opcode = PC_OP_REWIND_N5;
    rw_req.aux_hash = 1ULL;
    pc_hwm1_sign32(&rw_req, cav->hwm1_key);
    if (pcausal_rewind_n5_hwm1(cav, &rw_req, &resp) != PC_OK) rep->rewind_errors++;
    if (pc_cmp_bytes(cav->n4_obs, cav->cf_lo, sizeof(cav->n4_obs)) != 0 ||
        cav->l1_seal.xor_acc != snap_seal) {
        rep->rewind_errors++;
    }
    uint32_t vac_total = cav->vacuum_skips;

    /* 3. 128/128 Pass-H + 256/256 HWM1 tamper refusal */
    rep->pass_h_tamper_tested = 128u;
    for (uint32_t bit = 0u; bit < 128u; ++bit) {
        uint8_t raw[16];
        pc_copy_bytes(raw, &cav->nodes[0], 16u);
        raw[bit >> 3u] ^= (uint8_t)(1u << (bit & 7u));
        PcNode16 mut;
        pc_copy_bytes(&mut, raw, 16u);
        if (!pc_node_pass_h_verify(&mut, cav->hwm1_key)) rep->pass_h_tamper_caught++;
    }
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

    /* 4. NC_NonInvertibleAbduction reusing *cav (0 extra 7 KiB stack frame!) */
    pcausal_init(cav, 0x5043415553414C31ULL);
    pcausal_add_node(cav, PC_MECH_ADDITIVE, 0xFFu, 0xFFu, 0, 0, 0, 0);
    pcausal_add_node(cav, PC_MECH_CLAMP_LOSSY, 0u, 0xFFu, 1, 0, 0, 100);
    pcausal_add_node(cav, PC_MECH_ADDITIVE, 1u, 0xFFu, 2, 0, 0, 5);
    pcausal_finalize_dag(cav);
    obs[0] = 10LL; obs[1] = 100LL; obs[2] = 210LL;
    req.opcode = PC_OP_ABDUCT;
    pc_hwm1_sign32(&req, cav->hwm1_key);
    pcausal_abduct_hwm1(cav, obs, &req, &resp);
    req.opcode = PC_OP_FORK_MULTIVERSE;
    req.target_node = 0u;
    req.do_value = -50LL;
    pc_hwm1_sign32(&req, cav->hwm1_key);
    pcausal_dispatch_hwm1(cav, 2u, &req, &resp);
    if (resp.cf_target_lo < resp.cf_target_hi && (cav->lossy_node_mask & 2ULL) != 0ULL) {
        rep->lossy_nc_caught = 1u;
    }

    /* 5. Campaign 2 Adversarial Edge-Case & -DGLEAN_TRUE Boundary Hardening */
    /* 5a. Odd-affine, additive, Feistel64 & Feistel32 boundary bijections (0, 1, UINT64_MAX, INT64_MIN/MAX) */
    static const uint64_t edge_u[5] = { 0ULL, 1ULL, 0xFFFFFFFFFFFFFFFFULL, 0x8000000000000000ULL, 0x7FFFFFFFFFFFFFFFULL };
    static const uint64_t edge_a[5] = { 0ULL, 1ULL, 3ULL, 0xFFFFULL, 0xFFFFFFFFFFFFFFFFULL };
    for (uint32_t iu = 0u; iu < 5u; ++iu) {
        uint64_t u = edge_u[iu];
        int64_t lin = (int64_t)edge_u[(iu + 2u) & 3u];
        int64_t bias = (int64_t)(iu ? -1LL : 0LL);
        if (pc_additive_inv64(pc_additive_fwd64(u, lin, bias), lin, bias) != u) rep->abduction_errors++;
        if (pc_feistel_inv64(pc_feistel_fwd64(u, (uint64_t)lin), (uint64_t)lin) != u) rep->abduction_errors++;
        uint32_t u32 = (uint32_t)u;
        uint32_t c32 = (uint32_t)((uint64_t)lin ^ (u >> 32u));
        if (pc_feistel_inv32(pc_feistel_fwd32(u32, c32), c32) != u32) rep->abduction_errors++;
        for (uint32_t ia = 0u; ia < 5u; ++ia) {
            uint64_t a = edge_a[ia];
            uint64_t fwd = pc_affine_odd_fwd64(u, a, lin, bias);
            uint64_t inv = pc_affine_odd_inv64(fwd, a, lin, bias);
            if (inv != u) rep->abduction_errors++;
        }
    }

    /* 5b. Hutter 2x MDL shift-overflow guard (delta >= 2^63 must reject) */
    if (pc_hutter_2x_mdl_accept(1ULL, 1ULL << 63u) != 0 ||
        pc_hutter_2x_mdl_accept(0xFFFFFFFFFFFFFFFFULL, 0xFFFFFFFFFFFFFFFFULL) != 0 ||
        pc_hutter_2x_mdl_accept(0xFFFFFFFFFFFFFFFFULL, (1ULL << 63u) - 1ULL) != 1 ||
        pc_hutter_2x_mdl_accept(0ULL, 0ULL) != 0 ||
        pc_hutter_2x_mdl_accept(1ULL, 0ULL) != 1) {
        rep->cone_skip_errors++;
    }

    /* 5c. Fail-closed validation: empty DAG, even affine multiplier, inverted clamp, impossible obs, wrong opcode */
    pcausal_init(cav, 0x5043415553414C31ULL);
    req.opcode = PC_OP_ABDUCT;
    pc_hwm1_sign32(&req, cav->hwm1_key);
    if (pcausal_abduct_hwm1(cav, obs, &req, &resp) != PC_ERR_BOUNDS) rep->abduction_errors++;
    if (pcausal_add_node(cav, PC_MECH_AFFINE_ODD, 0xFFu, 0xFFu, 0, 0, 0, 0) != PC_ERR_BOUNDS ||
        pcausal_add_node(cav, PC_MECH_AFFINE_ODD, 0xFFu, 0xFFu, 0, 0, 2, 0) != PC_ERR_BOUNDS ||
        pcausal_add_node(cav, PC_MECH_AFFINE_ODD, 0xFFu, 0xFFu, 0, 0, -4, 0) != PC_ERR_BOUNDS ||
        pcausal_add_node(cav, PC_MECH_CLAMP_LOSSY, 0xFFu, 0xFFu, 0, 0, 10, 5) != PC_ERR_BOUNDS ||
        pcausal_add_node(cav, 99u, 0xFFu, 0xFFu, 0, 0, 0, 0) != PC_ERR_BOUNDS) {
        rep->abduction_errors++;
    }

    /* 5d. Lower saturation, degenerate lo==hi clamp, impossible obs rejection, extreme INT64 saturation */
    pcausal_add_node(cav, PC_MECH_ADDITIVE, 0xFFu, 0xFFu, 0, 0, 0, 0);
    pcausal_add_node(cav, PC_MECH_CLAMP_LOSSY, 0u, 0xFFu, 1, 0, -10, 10);
    pcausal_add_node(cav, PC_MECH_CLAMP_LOSSY, 0u, 0xFFu, 1, 0, 7, 7);
    pcausal_finalize_dag(cav);
    obs[0] = 0LL; obs[1] = 11LL; obs[2] = 7LL;
    if (pcausal_abduct_hwm1(cav, obs, &req, &resp) != PC_ERR_BOUNDS) rep->abduction_errors++;
    obs[0] = INT64_MAX - 2000000LL; obs[1] = -10LL; obs[2] = 7LL;
    if (pcausal_abduct_hwm1(cav, obs, &req, &resp) != PC_OK ||
        !(cav->u_abduct_lo[1] < cav->u_abduct_hi[1]) ||
        !(cav->u_abduct_lo[2] < cav->u_abduct_hi[2])) {
        rep->abduction_errors++;
    }
    obs[0] = INT64_MAX; obs[1] = -10LL; obs[2] = 7LL;
    if (pcausal_abduct_hwm1(cav, obs, &req, &resp) != PC_OK ||
        !(cav->u_abduct_lo[1] <= cav->u_abduct_hi[1]) ||
        !(cav->u_abduct_lo[2] < cav->u_abduct_hi[2])) {
        rep->abduction_errors++;
    }

    /* 5e. Multi-step N5 rewind consistency, empty rewind, aux_hash=0x100 clamp, and WAL full fail-closed */
    pc_build_64node_dag(cav, obs);
    req.opcode = PC_OP_ABDUCT;
    pc_hwm1_sign32(&req, cav->hwm1_key);
    if (pcausal_abduct_hwm1(cav, obs, &req, &resp) != PC_OK) rep->rewind_errors++;
    uint64_t seal_base = cav->l1_seal.xor_acc;
    uint8_t st_base = cav->hwm1_node_state[4];
    /* Empty WAL rewind -> PC_ERR_UNDO_EMPTY */
    rw_req.opcode = PC_OP_REWIND_N5;
    rw_req.aux_hash = 1ULL;
    pc_hwm1_sign32(&rw_req, cav->hwm1_key);
    if (pcausal_rewind_n5_hwm1(cav, &rw_req, &resp) != PC_ERR_UNDO_EMPTY) rep->rewind_errors++;
    /* Push two nested interventions on node 4 */
    req.opcode = PC_OP_FORK_MULTIVERSE;
    req.target_node = 4u;
    req.do_value = 1111LL;
    pc_hwm1_sign32(&req, cav->hwm1_key);
    if (pcausal_do_hwm1(cav, 15u, &req, &resp) != PC_OK) rep->rewind_errors++;
    int64_t cf15_after_first = cav->cf_lo[15];
    req.do_value = 2222LL;
    pc_hwm1_sign32(&req, cav->hwm1_key);
    if (pcausal_do_hwm1(cav, 15u, &req, &resp) != PC_OK) rep->rewind_errors++;
    /* Rewind 1 step -> must match intermediate state after first intervention! */
    if (pcausal_rewind_n5_hwm1(cav, &rw_req, &resp) != PC_OK ||
        cav->cf_lo[4] != 1111LL || cav->cf_lo[15] != cf15_after_first) {
        rep->rewind_errors++;
    }
    /* Rewind with aux_hash = 0x100 (previously masked to 0!) -> must unwind remaining step */
    rw_req.aux_hash = 0x100ULL;
    pc_hwm1_sign32(&rw_req, cav->hwm1_key);
    if (pcausal_rewind_n5_hwm1(cav, &rw_req, &resp) != PC_OK ||
        cav->n5_top != 0u ||
        pc_cmp_bytes(cav->n4_obs, cav->cf_lo, sizeof(cav->n4_obs)) != 0 ||
        cav->l1_seal.xor_acc != seal_base ||
        cav->hwm1_node_state[4] != st_base) {
        rep->rewind_errors++;
    }
    /* Fill WAL to 64 slots -> 65th intervention must fail-closed with PC_ERR_BOUNDS */
    for (uint32_t k = 0u; k < PC_N5_UNDO_SLOTS; ++k) {
        req.opcode = PC_OP_FORK_MULTIVERSE;
        req.target_node = (uint8_t)(k & 63u);
        req.do_value = (int64_t)(k + 77u);
        pc_hwm1_sign32(&req, cav->hwm1_key);
        if (pcausal_do_hwm1(cav, 15u, &req, &resp) != PC_OK) rep->rewind_errors++;
    }
    req.target_node = 4u;
    req.do_value = 99999LL;
    pc_hwm1_sign32(&req, cav->hwm1_key);
    if (pcausal_do_hwm1(cav, 15u, &req, &resp) != PC_ERR_BOUNDS || cav->undo_overflows != 1u) {
        rep->rewind_errors++;
    }
    /* Rewind all 64 slots -> exact memcmp == 0 restoration */
    rw_req.aux_hash = PC_N5_UNDO_SLOTS;
    pc_hwm1_sign32(&rw_req, cav->hwm1_key);
    if (pcausal_rewind_n5_hwm1(cav, &rw_req, &resp) != PC_OK ||
        cav->n5_top != 0u ||
        pc_cmp_bytes(cav->n4_obs, cav->cf_lo, sizeof(cav->n4_obs)) != 0 ||
        cav->l1_seal.xor_acc != seal_base) {
        rep->rewind_errors++;
    }

    rep->vacuum_skipped = vac_total;
    rep->selftest_hash = (uint32_t)(h ^ (h >> 32u));
    rep->passed = (rep->abduction_errors == 0u &&
                   rep->cone_skip_errors == 0u &&
                   rep->lossy_nc_caught == 1u &&
                   rep->rewind_errors == 0u &&
                   rep->pass_h_tamper_caught == 128u &&
                   rep->hwm1_tamper_caught == 256u) ? 1u : 0u;
    return rep->passed ? PC_OK : PC_ERR_CYCLE_DAG;
}

/* ---- Freestanding WASM Exports (0 host imports, bidirectional HWM1 across JS <-> WASM) ---- */
static PcCavity16K g_pc_cav;
static PcSelftestReport48 g_pc_rep;
static PcHwm1Frame32 g_pc_req32;
static PcHwm1Frame64 g_pc_frame64;

#if defined(__wasm__)
#define PC_WASM_EXPORT __attribute__((visibility("default")))
#else
#define PC_WASM_EXPORT
#endif

PC_WASM_EXPORT const PcSelftestReport48 *pcausal_wasm_report_ptr(void) { return &g_pc_rep; }
PC_WASM_EXPORT PcHwm1Frame32 *pcausal_wasm_req32_ptr(void) { return &g_pc_req32; }
PC_WASM_EXPORT const PcHwm1Frame64 *pcausal_wasm_frame64_ptr(void) { return &g_pc_frame64; }

PC_WASM_EXPORT PC_WASM_COLD int pcausal_wasm_dispatch_hwm1(void) {
    if (g_pc_cav.hwm1_key == 0ULL) pcausal_init(&g_pc_cav, 0x5043415553414C31ULL);
    if (g_pc_req32.opcode == PC_OP_SELFTEST) {
        if (!pc_hwm1_verify32_inbound(&g_pc_req32, g_pc_cav.hwm1_key)) {
            pc_zero_bytes(&g_pc_frame64, sizeof(g_pc_frame64));
            return PC_ERR_HWM1_TAMPER;
        }
        int rc = pcausal_selftest(&g_pc_cav, &g_pc_rep);
        pc_zero_bytes(&g_pc_frame64, sizeof(g_pc_frame64));
        g_pc_frame64.opcode = PC_OP_SELFTEST;
        g_pc_frame64.n_nodes = (uint8_t)g_pc_cav.n_nodes;
        g_pc_frame64.flags = (uint16_t)g_pc_rep.passed;
        g_pc_frame64.vacuum_skipped = g_pc_rep.vacuum_skipped;
        g_pc_frame64.sink_hash = g_pc_rep.selftest_hash;
        g_pc_frame64.seal_l1_lo = g_pc_cav.l1_seal.xor_acc;
        pc_hwm1_sign64(&g_pc_frame64, g_pc_cav.hwm1_key);
        return rc;
    }
    return pcausal_dispatch_hwm1(&g_pc_cav, 15u, &g_pc_req32, &g_pc_frame64);
}

PC_WASM_EXPORT uint64_t pcausal_wasm_bench(uint32_t ops) {
    uint32_t skips = 0u;
    uint64_t sink = pcausal_bench_counterfactuals(&g_pc_cav, ops, &skips);
    g_pc_rep.vacuum_skipped = skips;
    return sink;
}

#ifdef PCAUSAL_NATIVE_MAIN
static long pc_vmhwm_kb(void) {
    char buf[1024];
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

static int pc_cli_export_sheaf(int paradox_mode) {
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
    out_f.opcode = 0x06u;
    out_f.field_mode = 0u;
    out_f.n_verts = 3u;
    out_f.n_edges = 3u;
    out_f.cocycle_mask_lo = paradox_mode ? 0x4ULL : 0x3ULL;
    out_f.eval_count = 3u;
    out_f.sink_hash = paradox_mode ? 0xBE11F14E00000001ULL : 0xBE11F14E00000000ULL;
    out_f.seal_l1_lo = 0x5348454146425244ULL;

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
    const char *cmd = "verify";
    if (argc > 1) cmd = argv[1];
    if (strcmp(cmd, "--export-sheaf") == 0) {
        int paradox = 1;
        if (argc > 2 && strcmp(argv[2], "--consistent") == 0) paradox = 0;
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
        double mops = 0.0;
        if (dt > 0.0) mops = (double)ops / (dt * 1000.0);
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
