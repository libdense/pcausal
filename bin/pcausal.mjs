#!/usr/bin/env node
/**
 * pcausal — Pure-Softspace Exact Bijective Counterfactual (do-Calculus) CLI.
 * Zero external dependencies; async WebAssembly.instantiate (0 WASM_MAINTHREAD_SYNC_4K).
 */
import fs from "node:fs";
import path from "node:path";
import { performance } from "node:perf_hooks";
import { fileURLToPath } from "node:url";

const HERE = path.dirname(fileURLToPath(import.meta.url));
const ROOT = path.resolve(HERE, "..");
const WASM_PATH = path.join(ROOT, "wasm", "pcausal.wasm");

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
    const ok = ex.pcausal_wasm_selftest();
    const rep = readReport(ex.memory, ex.pcausal_wasm_report_ptr());
    console.log(JSON.stringify({ backend: "wasm32-simd128", wasm_bytes: wasmBytes, ...rep }));
    process.exit(ok === 1 ? 0 : 1);
  }
  if (cmd === "bench") {
    let ops = 200000;
    for (let i = 1; i < args.length; i++) {
      if (args[i] === "--ops" && i + 1 < args.length) ops = Number(args[++i]);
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
      mops_s: Number((ops / (dt * 1000)).toFixed(3)),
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
