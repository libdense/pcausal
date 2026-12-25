#!/usr/bin/env node
/**
 * pcausal — Pure-Softspace Exact Bijective Counterfactual (do-Calculus) CLI v1.1.0
 * Zero external dependencies; async WebAssembly.instantiate + bidirectional fail-closed HWM1 JS<->WASM seam.
 */
import fs from "node:fs";
import path from "node:path";
import { performance } from "node:perf_hooks";
import { fileURLToPath } from "node:url";

const HERE = path.dirname(fileURLToPath(import.meta.url));
const ROOT = path.resolve(HERE, "..");
const WASM_PATH = path.join(ROOT, "wasm", "pcausal.wasm");

const HWM1_MAGIC = 0x314d5748;
const PC_KEY = 0x5043415553414c31n;
const MASK64 = 0xffffffffffffffffn;

function rotl64(x, r) {
  const s = BigInt(r & 63);
  return s === 0n ? x : (((x << s) | (x >> (64n - s))) & MASK64);
}

function siparxMix(acc, word, key) {
  let v0 = (acc ^ key ^ 0x736f6d6570736575n) & MASK64;
  let v1 = (word ^ 0x646f72616e646f6dn) & MASK64;
  v0 = (v0 + v1) & MASK64; v1 = rotl64(v1, 13) ^ v0; v0 = rotl64(v0, 32);
  v0 = (v0 + v1) & MASK64; v1 = rotl64(v1, 17) ^ v0; v0 = rotl64(v0, 21);
  v0 = (v0 + v1) & MASK64; v1 = rotl64(v1, 16) ^ v0;
  return (v0 ^ v1) & MASK64;
}

function signHwm1Req32(mem, ptr, opcode, targetNode, doValue, auxHash, key = PC_KEY) {
  const dv = new DataView(mem.buffer, ptr, 32);
  dv.setUint32(0, HWM1_MAGIC, true);
  dv.setUint8(4, opcode);
  dv.setUint8(5, targetNode);
  dv.setUint16(6, 1, true);
  dv.setBigInt64(8, doValue, true);
  dv.setBigUint64(16, auxHash, true);
  const w0 = BigInt(HWM1_MAGIC) | (BigInt(opcode) << 32n) | (BigInt(targetNode) << 40n) | (1n << 48n);
  const h = siparxMix(w0, BigInt.asUintN(64, doValue), key);
  const mac64 = siparxMix(h, auxHash, key ^ 0x48574d31433332n);
  dv.setBigUint64(24, mac64, true);
}

function verifyHwm1Frame64(mem, ptr, key = PC_KEY) {
  const dv = new DataView(mem.buffer, ptr, 64);
  const magic = dv.getUint32(0, true);
  if (magic !== HWM1_MAGIC) throw new Error(`HWM1 magic mismatch: 0x${magic.toString(16)}`);
  const opcode = dv.getUint8(4);
  const nNodes = dv.getUint8(5);
  const flags = dv.getUint16(6, true);
  const activeCone = dv.getUint32(8, true);
  const vacSkip = dv.getUint32(12, true);
  const cfLo = dv.getBigUint64(16, true);
  const cfHi = dv.getBigUint64(24, true);
  const evalCount = dv.getBigUint64(32, true);
  const sinkHash = dv.getBigUint64(40, true);
  const sealL1Lo = dv.getBigUint64(48, true);
  const mac64 = dv.getBigUint64(56, true);

  const w0 = BigInt(magic) | (BigInt(opcode) << 32n) | (BigInt(nNodes) << 40n) | (BigInt(flags) << 48n);
  const w1 = BigInt(activeCone) | (BigInt(vacSkip) << 32n);
  let h = siparxMix(w0, w1, key);
  h = siparxMix(h, cfLo,      key ^ 0x1111111111111111n);
  h = siparxMix(h, cfHi,      key ^ 0x2222222222222222n);
  h = siparxMix(h, evalCount, key ^ 0x3333333333333333n);
  h = siparxMix(h, sinkHash,  key ^ 0x4444444444444444n);
  const expect = siparxMix(h, sealL1Lo, key ^ 0x48574d31433634n);
  if (expect !== mac64) throw new Error("FAIL-CLOSED: outbound WASM HWM1 frame64 MAC mismatch");
  return { sinkHash, mac64 };
}

async function loadWasm() {
  const bytes = fs.readFileSync(WASM_PATH);
  const { module, instance } = await WebAssembly.instantiate(bytes, {});
  const imports = WebAssembly.Module.imports(module);
  if (imports.length !== 0) {
    throw new Error(`pcausal.wasm expected 0 imports, found ${imports.length}`);
  }
  return { ex: instance.exports, wasmBytes: bytes.byteLength };
}

function readReport(mem, ptr) {
  const dv = new DataView(mem.buffer, ptr, 48);
  return {
    status: dv.getUint32(0, true) === 1 ? "PASS" : "FAIL",
    abduction_errors: dv.getUint32(4, true),
    cone_skip_errors: dv.getUint32(8, true),
    lossy_nc_caught: dv.getUint32(12, true),
    pass_h_tamper: `${dv.getUint32(16, true)}/${dv.getUint32(20, true)}`,
    hwm1_tamper: `${dv.getUint32(24, true)}/${dv.getUint32(28, true)}`,
    rewind_errors: dv.getUint32(32, true),
    selftest_hash: "0x" + (dv.getUint32(36, true) >>> 0).toString(16).padStart(8, "0"),
    cavity_bytes: dv.getUint32(40, true),
    vacuum_skipped: dv.getUint32(44, true),
  };
}

async function main() {
  const args = process.argv.slice(2);
  const cmd = args[0] || "verify";
  const { ex, wasmBytes } = await loadWasm();

  if (cmd === "verify") {
    signHwm1Req32(ex.memory, ex.pcausal_wasm_req32_ptr(), 0x17, 0, 0n, 0n);
    const rc = ex.pcausal_wasm_dispatch_hwm1();
    const outFrame = verifyHwm1Frame64(ex.memory, ex.pcausal_wasm_frame64_ptr());
    const rep = readReport(ex.memory, ex.pcausal_wasm_report_ptr());
    console.log(JSON.stringify({
      backend: "wasm32-simd128",
      wasm_bytes: wasmBytes,
      hwm1_js_wasm_verified: true,
      hwm1_out_mac: "0x" + outFrame.mac64.toString(16).padStart(16, "0"),
      ...rep,
    }));
    process.exit(rc === 0 && rep.status === "PASS" ? 0 : 1);
  }
  if (cmd === "bench") {
    let ops = 200000;
    for (let i = 1; i < args.length; i++) {
      if (args[i] === "--ops" && i + 1 < args.length) {
        const parsed = Number(args[++i]);
        if (!Number.isInteger(parsed) || parsed < 0 || parsed > 0xffffffff) {
          throw new Error(`Invalid --ops value: ${args[i]}`);
        }
        ops = parsed;
      }
    }
    const t0 = performance.now();
    const sink = BigInt.asUintN(64, ex.pcausal_wasm_bench(ops));
    const dt = performance.now() - t0;
    const rep = readReport(ex.memory, ex.pcausal_wasm_report_ptr());
    console.log(JSON.stringify({
      backend: "wasm32-simd128",
      wasm_bytes: wasmBytes,
      ops,
      elapsed_ms: Number(dt.toFixed(3)),
      mops_s: dt > 0 ? Number((ops / (dt * 1000)).toFixed(3)) : 0,
      vacuum_skips: rep.vacuum_skipped,
      sink: "0x" + sink.toString(16).padStart(16, "0"),
    }));
    process.exit(0);
  }
  console.error("Usage: pcausal [verify | bench [--ops N]]");
  process.exit(1);
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});
