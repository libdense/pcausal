import glean.speak
open glean

/-!
  pcausal / law/pcausal_scm.lean
  Closed-world, proof-carrying glean 0.8.1 Structural Causal Model (SCM) & N5 Multiverse Laws:
    - `pc_scm_additive` / `_back`     : Exact wrapping-u64 additive SCM forward & t < 0 abduction
    - `pc_scm_feistel64` / `_back`    : Exact 2-round balanced 64-bit Feistel bijection & abduction
    - `pc_scm_affine_odd` / `_back`   : Exact odd-affine bijection & abduction via lent wire `tmp[1]`
    - `pc_scm_feistel32` / `_back`    : Exact 2-round balanced 32-bit (16b+16b) GPU Feistel & abduction
    - `pc_n5_overlay_step` / `_back`  : Exact N2/N5 involutory XOR intervention + L1 seal update & rewind

  ZERO hand-written inverses, ZERO foreign calls (`closed = true`, `foreign = []`),
  ZERO hot LUTs, ZERO FMA, ZERO libm.
-/

world pcausal_scm closed where
  registers
    val[z < 1]    : u64       -- 64-bit causal node value / N2-N5 overlay slot
    l1_xor[z < 1] : u64       -- L1 O(changed) incremental seal XOR accumulator
    l1_sum[z < 1] : u64       -- L1 O(changed) incremental seal sum accumulator
    f64_l[z < 1]  : u32       -- 64-bit Feistel left half
    f64_r[z < 1]  : u32       -- 64-bit Feistel right half
    f32_l[z < 1]  : u16       -- 32-bit GPU Feistel left half
    f32_r[z < 1]  : u16       -- 32-bit GPU Feistel right half
    f32_p[z < 1]  : u32       -- 4-byte tail alignment register (0 struct padding bytes)
    tmp[k]        : u64 lent  -- lent wire for reversible odd-affine bijection
  fns
    pc_u32(x) = x & 4294967295
    pc_u16(x) = x & 65535

/-- Forward additive SCM mechanism (`_back` mechanically synthesizes exact t < 0 abduction). -/
law pc_scm_additive(lin, bias) of pcausal_scm {
  val[0] += addl(lin, bias)
}

/-- Forward 2-round balanced 64-bit Feistel SCM bijection (`_back` = exact inverse abduction). -/
law pc_scm_feistel64(k0, k1) of pcausal_scm {
  {
    let z0 = pc_u32(mull(pc_u32(f64_r[0] ^ k0), 2654435761))
    let z1 = pc_u32(mull(z0 ^ shrl(z0, 15), 2246822519))
    f64_l[0] ^= pc_u32(z1 ^ shrl(z1, 13))
  }
  f64_l[0] <-> f64_r[0]
  {
    let w0 = pc_u32(mull(pc_u32(f64_r[0] ^ k1), 2654435761))
    let w1 = pc_u32(mull(w0 ^ shrl(w0, 15), 2246822519))
    f64_l[0] ^= pc_u32(w1 ^ shrl(w1, 13))
  }
  f64_l[0] <-> f64_r[0]
}

/-- Forward odd-affine SCM bijection (`_back` = exact Newton-inverse abduction, lent wire verified by -DGLEAN_TRUE). -/
law pc_scm_affine_odd(a_raw, lin, bias) of pcausal_scm {
  let a  = a_raw | 1
  let x1 = mull(a,  subl(2, mull(a, a)))
  let x2 = mull(x1, subl(2, mull(a, x1)))
  let x3 = mull(x2, subl(2, mull(a, x2)))
  let x4 = mull(x3, subl(2, mull(a, x3)))
  let x5 = mull(x4, subl(2, mull(a, x4)))
  let inv_a = mull(x5, subl(2, mull(a, x5)))
  borrow tmp[1] {
    tmp[0] ^= mull(a, val[0])
    val[0] ^= mull(inv_a, tmp[0])
    val[0] <-> tmp[0]
  }
  val[0] += addl(lin, bias)
}

/-- Forward 2-round balanced 32-bit (16b+16b) GPU Feistel bijection (`_back` = exact GPU abduction). -/
law pc_scm_feistel32(k0, k1) of pcausal_scm {
  {
    let z0 = addl(mull(pc_u16(f32_r[0] ^ k0), 40503), 20860)
    f32_l[0] ^= pc_u16(z0 ^ shrl(z0, 7))
  }
  f32_l[0] <-> f32_r[0]
  {
    let z1 = addl(mull(pc_u16(f32_r[0] ^ k1), 40503), 20860)
    f32_l[0] ^= pc_u16(z1 ^ shrl(z1, 7))
  }
  f32_l[0] <-> f32_r[0]
}

/-- Forward N2/N5 involutory XOR intervention + L1 O(changed) seal update (`_back` = exact N5 rewind). -/
law pc_n5_overlay_step(delta, seal_old, seal_new) of pcausal_scm {
  val[0] ^= delta
  l1_xor[0] ^= (seal_old ^ seal_new)
  l1_sum[0] += subl(seal_new, seal_old)
}

def main : IO Unit := speak "" pcausal_scm [
  pc_scm_additive.c,
  pc_scm_feistel64.c,
  pc_scm_affine_odd.c,
  pc_scm_feistel32.c,
  pc_n5_overlay_step.c
]
