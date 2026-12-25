#!/usr/bin/env python3
"""Clean-room adversarial verifier for pcausal (python3 -B -O safe: 0 assert gates, 0 hardcoded paths)."""
import json
import os
import re
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent


def run_cmd(cmd, *, stdin_data=None, cwd=ROOT):
    p = subprocess.run(cmd, input=stdin_data, capture_output=True, text=True, cwd=str(cwd))
    return p.returncode, p.stdout, p.stderr


def fail(msg):
    print(f"[FAIL] {msg}", file=sys.stderr)
    sys.exit(1)


def main():
    results = {}

    # 1. Core LOC budget (< 1100 LOC)
    core_loc = len((ROOT / "src" / "pcausal_core.c").read_text().splitlines())
    if core_loc > 1100:
        fail(f"core LOC {core_loc} > 1100")
    results["core_loc"] = core_loc

    # 2. Multi-compiler & WASM 5-way bit-exact parity
    with tempfile.TemporaryDirectory(prefix="pcausal_cr_") as td:
        td_p = Path(td)
        b_o0 = td_p / "pcausal_o0"
        b_cl = td_p / "pcausal_clang"
        b_as = td_p / "pcausal_asan"
        builds = [
            (["gcc", "-O0", "-std=c11", "-Wall", "-Wextra", "-Werror", "-ffp-contract=off",
              "-DPCAUSAL_NATIVE_MAIN", str(ROOT / "src/pcausal_core.c"), "-o", str(b_o0)], "gcc_o0"),
            (["clang", "-O3", "-std=c11", "-Wall", "-Wextra", "-Werror", "-ffp-contract=off",
              "-DPCAUSAL_NATIVE_MAIN", str(ROOT / "src/pcausal_core.c"), "-o", str(b_cl)], "clang_o3"),
            (["clang", "-O3", "-std=c11", "-Wall", "-Wextra", "-Werror", "-ffp-contract=off",
              "-fsanitize=address,undefined", "-fno-sanitize-recover=all",
              "-DPCAUSAL_NATIVE_MAIN", str(ROOT / "src/pcausal_core.c"), "-o", str(b_as)], "asan_ubsan"),
        ]
        for cmd, tag in builds:
            rc, _, err = run_cmd(cmd)
            if rc != 0:
                fail(f"build {tag} failed: {err}")

        hashes = {}
        for tag, cmd in [
            ("gcc_o3", [str(ROOT / "bin/pcausal"), "verify"]),
            ("gcc_o0", [str(b_o0), "verify"]),
            ("clang_o3", [str(b_cl), "verify"]),
            ("asan_ubsan", [str(b_as), "verify"]),
            ("wasm32", ["node", str(ROOT / "bin/pcausal.mjs"), "verify"]),
        ]:
            rc, out, err = run_cmd(cmd)
            if rc != 0:
                fail(f"verify {tag} failed: {err}")
            obj = json.loads(out.strip())
            if obj.get("status") != "PASS":
                fail(f"verify {tag} not PASS: {obj}")
            if obj.get("lossy_nc_caught") != 1:
                fail(f"NC_NonInvertibleAbduction failed on {tag}: {obj}")
            if obj.get("pass_h_tamper") != "128/128" or obj.get("hwm1_tamper") != "256/256":
                fail(f"tamper gate failed on {tag}: {obj}")
            hashes[tag] = obj["selftest_hash"]

        if len(set(hashes.values())) != 1:
            fail(f"5-way selftest hash mismatch: {hashes}")
        results["parity_5way_hash"] = next(iter(hashes.values()))

    # 3. CPU zero-FMA and zero-libm check
    rc, dis, _ = run_cmd(["objdump", "-d", str(ROOT / "bin/pcausal")])
    if rc != 0 or re.search(r"\b(?:v?fmadd|v?fmsub|v?fnmadd|v?fnmsub)\b", dis):
        fail("CPU FMA instruction detected in bin/pcausal")
    rc, ldd_out, _ = run_cmd(["ldd", str(ROOT / "bin/pcausal")])
    if rc != 0 or "libm.so" in ldd_out:
        fail("libm.so dependency detected in bin/pcausal")
    results["cpu_zero_fma_and_libm"] = True

    # 4. WASM size <= 16 KiB
    wasm_sz = (ROOT / "wasm/pcausal.wasm").stat().st_size
    if wasm_sz > 16384:
        fail(f"wasm size {wasm_sz} > 16384")
    results["wasm_bytes"] = wasm_sz

    # 5. Constant-memory PeakRSS scaling (ops=24000 vs ops=240000 via in-process getrusage)
    def measure_rss_kb(ops_n):
        rc_m, out_m, err_m = run_cmd([str(ROOT / "bin/pcausal"), "bench", "--ops", str(ops_n)])
        if rc_m != 0:
            fail(f"rss bench {ops_n} failed: {err_m}")
        return int(json.loads(out_m.strip())["peak_rss_kb"])

    rss_small = measure_rss_kb(24000)
    rss_large = measure_rss_kb(240000)
    ratio = rss_large / max(rss_small, 1)
    if ratio > 1.05 or rss_large > 12288:
        fail(f"PeakRSS ratio {ratio:.4f} or rss {rss_large} KiB out of roofline")
    results["peak_rss_small_kb"] = rss_small
    results["peak_rss_large_kb"] = rss_large
    results["peak_rss_ratio"] = round(ratio, 4)

    # 6. Cross-repo HWM1 pipe interop with sibling psheaf (if present) + 1-bit tamper check
    psheaf_bin = ROOT.parent / "psheaf" / "bin" / "psheaf"
    if psheaf_bin.is_file():
        rc_p, hex_par, _ = run_cmd([str(ROOT / "bin/pcausal"), "--export-sheaf"])
        rc_c, hex_con, _ = run_cmd([str(ROOT / "bin/pcausal"), "--export-sheaf", "--consistent"])
        if rc_p != 0 or rc_c != 0:
            fail("export-sheaf failed")
        rc1, o1, _ = run_cmd([str(psheaf_bin), "verify", "--hwm1-stdin"], stdin_data=hex_par)
        rc2, o2, _ = run_cmd([str(psheaf_bin), "verify", "--hwm1-stdin"], stdin_data=hex_con)
        if rc1 != 0 or rc2 != 0:
            fail("HWM1 pipe interop failed")
        j1 = json.loads(o1.strip())
        j2 = json.loads(o2.strip())
        if j1.get("dim_h1") != 1 or j2.get("dim_h1") != 0:
            fail(f"unexpected gluing verdicts: {j1} vs {j2}")
        # Flip 1 nibble in hex frame -> MUST fail closed!
        flipped = ("1" if hex_par[0] == "0" else "0") + hex_par[1:]
        rc_t, _, _ = run_cmd([str(psheaf_bin), "verify", "--hwm1-stdin"], stdin_data=flipped)
        if rc_t == 0:
            fail("1-bit tampered HWM1 pipe frame was accepted!")
        results["hwm1_pipe_interop"] = {"paradox_h1": j1["dim_h1"], "consistent_h1": j2["dim_h1"], "tamper_refused": True}

    # 7. GPU SwarmChamber parity & zero hot disk
    gpu_bin = ROOT / "bin/pcausal_gpu"
    if gpu_bin.is_file():
        rc_g, out_g, err_g = run_cmd([str(gpu_bin), "4194304"])
        if rc_g != 0:
            fail(f"GPU run failed: {err_g}")
        gobj = json.loads(out_g.strip())
        if gobj.get("status") != "PASS" or gobj.get("parity_cpu_gpu") != 1 or gobj.get("hot_disk_write_bytes_delta") != 0:
            fail(f"GPU gate failed: {gobj}")
        results["gpu_swarm"] = gobj

    # 8. Pure-kernel Lean 4.37.1 proof spine
    rc_l, out_l, err_l = run_cmd(["lean", "-DwarningAsError=true", str(ROOT / "lean/PcausalProofs.lean")])
    if rc_l != 0 or "sorryAx" in (out_l + err_l):
        fail(f"Lean gate failed: {out_l}\n{err_l}")
    results["lean_theorems_verified"] = len(re.findall(r"^'PcausalProofs\.", out_l, re.M))

    # 9. Pure-glean 0.8.1 closed-world seal + -DGLEAN_TRUE 0-wrong runtime proof check
    seal_path = ROOT / "receipts" / "seal_pcausal_scm.json"
    if not seal_path.is_file():
        fail("missing receipts/seal_pcausal_scm.json")
    seal_obj = json.loads(seal_path.read_text())
    if seal_obj.get("closed") is not True or seal_obj.get("foreign") != []:
        fail(f"glean seal not closed: {seal_obj}")
    with tempfile.TemporaryDirectory(prefix="pcausal_gt_") as td_gt:
        gt_bin = Path(td_gt) / "pcausal_gt"
        rc_gt_b, _, err_gt_b = run_cmd([
            "gcc", "-O3", "-std=c11", "-Wall", "-Wextra", "-Werror", "-Wno-unused-function",
            "-Wno-sign-compare", "-ffp-contract=off", "-DGLEAN_TRUE", "-DPCAUSAL_NATIVE_MAIN",
            str(ROOT / "src/pcausal_core.c"), "-o", str(gt_bin),
        ])
        if rc_gt_b != 0:
            fail(f"GLEAN_TRUE build failed: {err_gt_b}")
        rc_gt, out_gt, err_gt = run_cmd([str(gt_bin), "verify"])
        if rc_gt != 0 or "0 of them were wrong" not in err_gt:
            fail(f"GLEAN_TRUE runtime check failed: rc={rc_gt} err={err_gt}")
        results["glean_closed_world"] = {"world": seal_obj["world"], "closed": True, "foreign": [], "glean_true": err_gt.strip()}

    print(json.dumps({"status": "PASS", "tool": "pcausal", **results}, indent=2))


if __name__ == "__main__":
    main()
