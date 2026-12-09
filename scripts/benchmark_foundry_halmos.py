#!/usr/bin/env python3
"""
Real Foundry (`forge test`) + Halmos (`halmos --solver z3`) Execution Harness Benchmark.
Compiles and runs every PrivilegeRWA-synthesized `.t.sol` exploit harness (`V01`-`V12` + `C01`-`C03`)
with REAL `forge test` (concrete EVM exploit confirmation) and REAL `halmos` (symbolic EVM counterexample
discovery via Z3 SMT), saving reproducible metrics to `reports/foundry_halmos_benchmark.json`.
"""
import json
import os
import re
import shutil
import subprocess
import tempfile
import time
from pathlib import Path
from typing import Any, Dict, List

PROJECT_ROOT = Path(__file__).resolve().parent.parent
HALMOS_BIN = str(PROJECT_ROOT / ".venv" / "bin" / "halmos")
FORGE_BIN = shutil.which("forge") or "/opt/homebrew/bin/forge"
SOLC_BIN = str(PROJECT_ROOT / ".venv" / "bin" / "solc")


def run_foundry_and_halmos_on_variants() -> Dict[str, Any]:
    manifest = json.loads((PROJECT_ROOT / "benchmark" / "variants_manifest.json").read_text())
    results: List[Dict[str, Any]] = []

    with tempfile.TemporaryDirectory(prefix="prwa_foundry_") as tmpdir:
        base_root = Path(tmpdir)

        for v in manifest:
            vid = v["variant_id"]
            is_vuln = v.get("is_vulnerable", True)
            harness_src = PROJECT_ROOT / "reports" / "exploits" / f"Exploit_{vid}.t.sol"
            if not harness_src.exists():
                results.append({"variant_id": vid, "error": "harness not found"})
                continue

            # Fresh isolated Foundry workspace per variant (only 2 .sol files -> fast & zero stale cache)
            root = base_root / vid
            (root / "src").mkdir(parents=True)
            (root / "test").mkdir(parents=True)
            (root / "foundry.toml").write_text(
                "[profile.default]\n"
                "src = 'src'\n"
                "test = 'test'\n"
                "out = 'out'\n"
                "libs = []\n"
                f"solc = '{SOLC_BIN}'\n"
                "optimizer = false\n"
                "dynamic_test_linking = false\n"
            )
            shutil.copy2(PROJECT_ROOT / v["file"], root / "src" / f"{vid}.sol")

            # Rewrite relative import `../<vid>.sol` -> `../src/<vid>.sol` inside isolated test dir
            code = harness_src.read_text().replace(f'import "../{vid}.sol";', f'import "../src/{vid}.sol";')
            test_file = root / "test" / f"Exploit_{vid}.t.sol"
            test_file.write_text(code)

            # 1. Run REAL `forge test --json`
            t0 = time.perf_counter()
            fproc = subprocess.run(
                [FORGE_BIN, "test", "--match-path", f"test/Exploit_{vid}.t.sol", "--json"],
                cwd=str(root),
                capture_output=True,
                text=True,
                timeout=120,
            )
            forge_ms = round((time.perf_counter() - t0) * 1000.0, 1)

            forge_passed = 0
            forge_failed = 0
            forge_tests: Dict[str, str] = {}
            try:
                raw_out = fproc.stdout.strip()
                jstart = raw_out.find("{")
                if jstart != -1:
                    fdata = json.loads(raw_out[jstart:])
                    for _, suite_res in fdata.items():
                        for tname, tres in suite_res.get("test_results", {}).items():
                            st = tres.get("status", "Unknown")
                            forge_tests[tname] = st
                            if st == "Success":
                                forge_passed += 1
                            else:
                                forge_failed += 1
            except Exception:
                pass

            # 2. Run REAL `halmos --solver z3` on `check_Reachability_*` functions
            halmos_ms = 0.0
            halmos_counterexamples = 0
            halmos_passed = 0
            halmos_checks: Dict[str, str] = {}
            ce_addrs: List[str] = []
            if "function check_" in code:
                t1 = time.perf_counter()
                hproc = subprocess.run(
                    [
                        HALMOS_BIN,
                        "--root", str(root),
                        "--solver", "z3",
                        "--function", "check_",
                        "--contract", f"Exploit_{vid}_Test",
                    ],
                    cwd=str(root),
                    capture_output=True,
                    text=True,
                    timeout=180,
                )
                halmos_ms = round((time.perf_counter() - t1) * 1000.0, 1)
                # Strip ANSI escape sequences before parsing Halmos output
                ansi_re = re.compile(r"\x1b\[[0-9;]*m")
                hout = ansi_re.sub("", hproc.stdout + "\n" + hproc.stderr)
                ce_addrs = re.findall(r"p_symbolicCaller_address_\S+\s*=\s*(0x[0-9a-fA-F]+)", hout)
                for line in hout.splitlines():
                    m_fail = re.search(r"\[FAIL\]\s+(\S+)", line)
                    m_pass = re.search(r"\[PASS\]\s+(\S+)", line)
                    if m_fail:
                        halmos_checks[m_fail.group(1)] = "COUNTEREXAMPLE_FOUND"
                        halmos_counterexamples += 1
                    elif m_pass:
                        halmos_checks[m_pass.group(1)] = "PASS_SAFE"
                        halmos_passed += 1

            entry = {
                "variant_id": vid,
                "is_vulnerable": is_vuln,
                "forge_elapsed_ms": forge_ms,
                "forge_passed": forge_passed,
                "forge_failed": forge_failed,
                "forge_tests": forge_tests,
                "halmos_elapsed_ms": halmos_ms,
                "halmos_counterexamples_found": halmos_counterexamples,
                "halmos_safe_passed": halmos_passed,
                "halmos_checks": halmos_checks,
                "halmos_counterexample_addresses": sorted(set(ce_addrs)),
            }
            results.append(entry)
            print(
                f"  {vid:38s} | forge: {forge_passed}P/{forge_failed}F ({forge_ms:6.1f}ms) "
                f"| halmos(z3): {halmos_counterexamples} CE / {halmos_passed} PASS ({halmos_ms:6.1f}ms)"
            )

    vulns = [r for r in results if r.get("is_vulnerable")]
    ctrls = [r for r in results if not r.get("is_vulnerable")]
    summary = {
        "foundry_version": subprocess.run([FORGE_BIN, "--version"], capture_output=True, text=True).stdout.strip(),
        "halmos_version": subprocess.run([HALMOS_BIN, "--version"], capture_output=True, text=True).stdout.strip(),
        "vulnerable_variants_total": len(vulns),
        "forge_exploit_tests_confirmed": sum(1 for r in vulns if r.get("forge_passed", 0) > 0 and r.get("forge_failed", 0) == 0),
        "halmos_symbolic_counterexamples_confirmed": sum(1 for r in vulns if r.get("halmos_counterexamples_found", 0) > 0),
        "benign_controls_total": len(ctrls),
        "forge_benign_defense_passed": sum(1 for r in ctrls if r.get("forge_passed", 0) > 0 and r.get("forge_failed", 0) == 0),
        "avg_forge_ms": round(sum(r.get("forge_elapsed_ms", 0) for r in results) / max(1, len(results)), 1),
        "avg_halmos_ms": round(sum(r.get("halmos_elapsed_ms", 0) for r in vulns) / max(1, len(vulns)), 1),
    }

    payload = {"summary": summary, "variant_results": results}
    out_path = PROJECT_ROOT / "reports" / "foundry_halmos_benchmark.json"
    out_path.write_text(json.dumps(payload, indent=2))
    print("\nSaved Foundry + Halmos benchmark to:", out_path)
    print(json.dumps(summary, indent=2))
    return payload


if __name__ == "__main__":
    run_foundry_and_halmos_on_variants()
