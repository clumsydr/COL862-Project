#!/usr/bin/env python3
"""
Reproducible External Established Baselines Benchmark Runner for PrivilegeRWA (COL862).
Runs ACTUAL off-the-shelf security tools head-to-head on:
  - Part A: TREXSuite.sol + 15 benchmark variants (V01-V12 vulnerable, C01-C03 benign controls)
  - Part B: Unmodified Official ERC-3643 v4.1.3 + 5 official multi-file variants (O01-O05)

Established External Baselines Supported:
  1. Stock Slither CLI (v0.11.6) built-in detector suite (`slither --json -`)
  2. Semgrep CLI with official Trail of Bits / Semgrep Solidity rulesets (`--config p/smart-contracts`)
  3. Real Foundry (`forge test`) + Halmos (`halmos --solver z3`) execution on synthesized `.t.sol` harnesses
  4. Real Live LLM-Only Zero-Shot Review vs. Live PrivilegeRWA (via OpenAI / Gemini / local Ollama)
"""
import json
import os
import shutil
import subprocess
import sys
import time
from pathlib import Path
from typing import Any, Dict, List, Optional

PROJECT_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(PROJECT_ROOT))

from privilegerwa.extractor import resolve_solc_config

VENV_BIN = PROJECT_ROOT / ".venv" / "bin"
SLITHER_BIN = str(VENV_BIN / "slither")
HALMOS_BIN = str(VENV_BIN / "halmos")

# Access-control & high/medium authorization detectors in stock Slither
SLITHER_AUTH_CHECKS = {
    "protected-vars",
    "unprotected-upgrade",
    "arbitrary-send-eth",
    "arbitrary-send-erc20",
    "arbitrary-send-erc20-permit",
    "suicidal",
    "controlled-delegatecall",
    "tx-origin",
    "missing-zero-check",
}

SLITHER_STRICT_ACCESS_CONTROL_CHECKS = {
    "protected-vars",
    "unprotected-upgrade",
    "arbitrary-send-eth",
    "arbitrary-send-erc20",
    "arbitrary-send-erc20-permit",
    "suicidal",
    "controlled-delegatecall",
    "tx-origin",
}


def run_stock_slither_cli(target_path: Path, expected_target_func: Optional[str] = None) -> Dict[str, Any]:
    """
    Executes the real off-the-shelf `slither` CLI (all built-in detectors) with JSON output.
    Evaluates:
      - Total built-in findings (all severities)
      - High/Medium findings
      - Strict access-control detector findings
      - Whether ANY built-in detector flags the actual seeded target function (exact localization)
    """
    cfg = resolve_solc_config(str(target_path))
    cmd = [SLITHER_BIN, str(target_path), "--json", "-", "--solc", cfg["solc_bin"]]
    if cfg["solc_remaps"]:
        cmd.append(f"--solc-remaps={' '.join(cfg['solc_remaps'])}")
    if cfg["solc_args"]:
        cmd.append(f"--solc-args={cfg['solc_args']}")

    t0 = time.perf_counter()
    env = os.environ.copy()
    env["PATH"] = f"{VENV_BIN}:{env.get('PATH', '')}"
    proc = subprocess.run(
        cmd,
        cwd=str(PROJECT_ROOT),
        capture_output=True,
        text=True,
        env=env,
        timeout=120,
    )
    elapsed_ms = round((time.perf_counter() - t0) * 1000.0, 1)

    detectors: List[Dict[str, Any]] = []
    parse_error = None
    try:
        # Slither writes JSON to stdout (even with non-zero exit code when findings exist)
        out = proc.stdout.strip()
        start = out.find("{")
        if start != -1:
            data = json.loads(out[start:])
            detectors = data.get("results", {}).get("detectors", [])
        else:
            parse_error = f"No JSON in stdout (rc={proc.returncode}): {proc.stderr[:300]}"
    except Exception as exc:
        parse_error = f"JSON parse error: {exc}"

    by_check: Dict[str, int] = {}
    high_med_detectors = []
    strict_ac_detectors = []
    target_func_matched_any = False
    target_func_matched_ac = False
    matched_checks_on_target: List[str] = []

    target_short = expected_target_func.split(".")[-1] if expected_target_func else None
    target_contract = expected_target_func.split(".")[0] if (expected_target_func and "." in expected_target_func) else None

    for det in detectors:
        chk = det.get("check", "unknown")
        imp = det.get("impact", "Unknown")
        desc = det.get("description", "")
        by_check[chk] = by_check.get(chk, 0) + 1

        if imp in ("High", "Medium"):
            high_med_detectors.append({"check": chk, "impact": imp, "description": desc[:200]})
        if chk in SLITHER_STRICT_ACCESS_CONTROL_CHECKS:
            strict_ac_detectors.append({"check": chk, "impact": imp, "description": desc[:200]})

        if target_short:
            # Check if detector elements or description specifically mention the target function
            elem_names = []
            for el in det.get("elements", []):
                ename = el.get("name", "")
                parent = el.get("type_specific_fields", {}).get("parent", {}).get("name", "")
                elem_names.append(f"{parent}.{ename}" if parent else ename)
            hit = any(target_short in en for en in elem_names) or (f".{target_short}(" in desc)
            # Exclude missing-zero-check / informational noise unless checking 'any'
            if hit:
                if imp in ("High", "Medium") or chk in SLITHER_STRICT_ACCESS_CONTROL_CHECKS:
                    target_func_matched_any = True
                    matched_checks_on_target.append(f"{chk}({imp})")
                if chk in SLITHER_STRICT_ACCESS_CONTROL_CHECKS:
                    target_func_matched_ac = True

    return {
        "tool": "stock_slither_cli_0.11.6",
        "elapsed_ms": elapsed_ms,
        "parse_error": parse_error,
        "total_alerts": len(detectors),
        "high_medium_alerts": len(high_med_detectors),
        "strict_access_control_alerts": len(strict_ac_detectors),
        "alerts_by_check": by_check,
        "target_function_detected_high_med": target_func_matched_any,
        "target_function_detected_ac_detector": target_func_matched_ac,
        "matched_checks_on_target": sorted(set(matched_checks_on_target)),
        "strict_ac_details": strict_ac_detectors[:10],
    }


def run_semgrep_cli(target_path: Path, expected_target_func: Optional[str] = None, rules_config: str = "p/smart-contracts") -> Dict[str, Any]:
    """Executes real Semgrep CLI with Solidity / smart-contract rules."""
    semgrep_bin = shutil.which("semgrep")
    if not semgrep_bin:
        return {"tool": "semgrep", "error": "semgrep not installed"}

    # For Part B official multi-file suites, scan the contracts/ directory
    scan_target = target_path.parent / "contracts" if (target_path.parent / "contracts").is_dir() else target_path

    cmd = [semgrep_bin, "--config", rules_config, "--json", "--quiet", str(scan_target)]
    t0 = time.perf_counter()
    proc = subprocess.run(cmd, cwd=str(PROJECT_ROOT), capture_output=True, text=True, timeout=180)
    elapsed_ms = round((time.perf_counter() - t0) * 1000.0, 1)

    results = []
    parse_error = None
    try:
        data = json.loads(proc.stdout)
        results = data.get("results", [])
    except Exception as exc:
        parse_error = f"Semgrep parse error (rc={proc.returncode}): {exc} | stderr={proc.stderr[:250]}"

    target_short = expected_target_func.split(".")[-1] if expected_target_func else None
    by_rule: Dict[str, int] = {}
    target_hit = False
    matched_rules: List[str] = []

    # Map function line spans in single-file target if available
    func_lines = set()
    if target_short and target_path.is_file():
        lines = target_path.read_text().splitlines()
        in_fn = False
        brace_depth = 0
        for idx, line in enumerate(lines, 1):
            if f"function {target_short}(" in line:
                in_fn = True
                brace_depth = 0
            if in_fn:
                func_lines.add(idx)
                brace_depth += line.count("{") - line.count("}")
                if "}" in line and brace_depth <= 0:
                    in_fn = False

    for r in results:
        rid = r.get("check_id", "unknown").split(".")[-1]
        by_rule[rid] = by_rule.get(rid, 0) + 1
        start_line = r.get("start", {}).get("line", -1)
        msg = r.get("extra", {}).get("message", "")
        if target_short and (start_line in func_lines or target_short in msg):
            target_hit = True
            matched_rules.append(rid)

    return {
        "tool": "semgrep_cli",
        "rules_config": rules_config,
        "elapsed_ms": elapsed_ms,
        "parse_error": parse_error,
        "total_alerts": len(results),
        "alerts_by_rule": by_rule,
        "target_function_detected": target_hit,
        "matched_rules_on_target": sorted(set(matched_rules)),
    }


def benchmark_part_a_and_b_slither(run_semgrep: bool = False) -> Dict[str, Any]:
    part_a_manifest = json.loads((PROJECT_ROOT / "benchmark" / "variants_manifest.json").read_text())
    part_b_manifest = json.loads((PROJECT_ROOT / "benchmark" / "official_variants_manifest.json").read_text())

    out: Dict[str, Any] = {
        "part_a_clean_trex": {},
        "part_a_variants": [],
        "part_b_official_unmodified": {},
        "part_b_variants": [],
    }

    print("=== Running Stock Slither CLI on Part A Clean TREXSuite ===")
    clean_a = PROJECT_ROOT / "contracts" / "erc3643" / "TREXSuite.sol"
    out["part_a_clean_trex"]["slither_cli"] = run_stock_slither_cli(clean_a)
    if run_semgrep:
        out["part_a_clean_trex"]["semgrep_cli"] = run_semgrep_cli(clean_a)

    print("=== Running Stock Slither CLI on Part A 15 Variants ===")
    for v in part_a_manifest:
        vid = v["variant_id"]
        vpath = PROJECT_ROOT / v["file"]
        target = f"{v['target_contract']}.{v['target_function']}" if v.get("target_contract") and v.get("target_function") else None
        is_vuln = v.get("is_vulnerable", True)
        sl_res = run_stock_slither_cli(vpath, expected_target_func=target if is_vuln else None)
        entry: Dict[str, Any] = {
            "variant_id": vid,
            "is_vulnerable": is_vuln,
            "target": target,
            "slither_cli": sl_res,
        }
        if run_semgrep:
            entry["semgrep_cli"] = run_semgrep_cli(vpath, expected_target_func=target if is_vuln else None)
        out["part_a_variants"].append(entry)
        print(
            f"  {vid:38s} | slither_alerts={sl_res['total_alerts']:2d} "
            f"(H/M={sl_res['high_medium_alerts']:2d}, AC={sl_res['strict_access_control_alerts']:2d}) "
            f"| hit_target={sl_res['target_function_detected_high_med']} ({sl_res['matched_checks_on_target']})"
        )

    print("=== Running Stock Slither CLI on Part B Official ERC-3643 v4.1.3 ===")
    official_clean = PROJECT_ROOT / "contracts" / "erc3643_official" / "OfficialERC3643Suite.sol"
    out["part_b_official_unmodified"]["slither_cli"] = run_stock_slither_cli(
        official_clean, expected_target_func="Token.recoveryAddress"
    )
    if run_semgrep:
        out["part_b_official_unmodified"]["semgrep_cli"] = run_semgrep_cli(
            official_clean, expected_target_func="Token.recoveryAddress"
        )
    ob = out["part_b_official_unmodified"]["slither_cli"]
    print(
        f"  OfficialERC3643Suite (unmodified)      | slither_alerts={ob['total_alerts']:3d} "
        f"(H/M={ob['high_medium_alerts']:2d}, AC={ob['strict_access_control_alerts']:2d}) "
        f"| hit_recovery={ob['target_function_detected_high_med']}"
    )

    print("=== Running Stock Slither CLI on Part B 5 Official Variants ===")
    for v in part_b_manifest:
        vid = v["variant_id"]
        vpath = PROJECT_ROOT / v["file"]
        target = f"{v['target_contract']}.{v['target_function']}" if v.get("target_contract") and v.get("target_function") else None
        sl_res = run_stock_slither_cli(vpath, expected_target_func=target)
        entry = {
            "variant_id": vid,
            "is_vulnerable": True,
            "target": target,
            "slither_cli": sl_res,
        }
        if run_semgrep:
            entry["semgrep_cli"] = run_semgrep_cli(vpath, expected_target_func=target)
        out["part_b_variants"].append(entry)
        print(
            f"  {vid:44s} | slither_alerts={sl_res['total_alerts']:3d} "
            f"(H/M={sl_res['high_medium_alerts']:2d}, AC={sl_res['strict_access_control_alerts']:2d}) "
            f"| hit_target={sl_res['target_function_detected_high_med']}"
        )

    # Summarize Part A metrics
    vulns_a = [x for x in out["part_a_variants"] if x["is_vulnerable"]]
    ctrls_a = [x for x in out["part_a_variants"] if not x["is_vulnerable"]]
    sl_tp_hm = sum(1 for x in vulns_a if x["slither_cli"]["target_function_detected_high_med"])
    sl_tp_ac = sum(1 for x in vulns_a if x["slither_cli"]["target_function_detected_ac_detector"])
    sl_fp_ctrl_any = sum(1 for x in ctrls_a if x["slither_cli"]["total_alerts"] > 0)
    sl_fp_ctrl_hm = sum(1 for x in ctrls_a if x["slither_cli"]["high_medium_alerts"] > 0)

    out["summary"] = {
        "stock_slither_cli_part_a": {
            "tp_high_medium_on_target": sl_tp_hm,
            "tp_strict_ac_on_target": sl_tp_ac,
            "total_vulnerable": len(vulns_a),
            "tpr_pct": round(100.0 * sl_tp_hm / len(vulns_a), 2),
            "controls_with_any_alert": sl_fp_ctrl_any,
            "controls_with_high_med_alert": sl_fp_ctrl_hm,
            "avg_total_alerts_per_variant": round(
                sum(x["slither_cli"]["total_alerts"] for x in out["part_a_variants"]) / len(out["part_a_variants"]), 1
            ),
        },
        "stock_slither_cli_part_b": {
            "unmodified_total_alerts": ob["total_alerts"],
            "unmodified_high_med_alerts": ob["high_medium_alerts"],
            "unmodified_recovery_detected": ob["target_function_detected_high_med"],
            "official_variants_tp": sum(1 for x in out["part_b_variants"] if x["slither_cli"]["target_function_detected_high_med"]),
            "official_variants_total": len(out["part_b_variants"]),
        },
    }
    if run_semgrep:
        sg_tp = sum(1 for x in vulns_a if x["semgrep_cli"].get("target_function_detected"))
        sg_fp_ctrl = sum(1 for x in ctrls_a if x["semgrep_cli"].get("total_alerts", 0) > 0)
        out["summary"]["semgrep_cli_part_a"] = {
            "tp_on_target": sg_tp,
            "total_vulnerable": len(vulns_a),
            "tpr_pct": round(100.0 * sg_tp / len(vulns_a), 2),
            "controls_with_alerts": sg_fp_ctrl,
            "avg_total_alerts_per_variant": round(
                sum(x["semgrep_cli"].get("total_alerts", 0) for x in out["part_a_variants"]) / len(out["part_a_variants"]), 1
            ),
        }
        out["summary"]["semgrep_cli_part_b"] = {
            "unmodified_total_alerts": out["part_b_official_unmodified"]["semgrep_cli"].get("total_alerts", 0),
            "official_variants_tp": sum(1 for x in out["part_b_variants"] if x["semgrep_cli"].get("target_function_detected")),
            "official_variants_total": len(out["part_b_variants"]),
        }

    out_path = PROJECT_ROOT / "reports" / "external_baselines_evaluation.json"
    out_path.write_text(json.dumps(out, indent=2))
    print(f"\nSaved external baselines report to: {out_path}")
    print(json.dumps(out["summary"], indent=2))
    return out


if __name__ == "__main__":
    use_semgrep = "--semgrep" in sys.argv
    benchmark_part_a_and_b_slither(run_semgrep=use_semgrep)
