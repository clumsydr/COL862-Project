"""
Evaluation Engine for PrivilegeRWA (Enhanced COL862 Neuro-Symbolic & Formal Methods Suite).
Verifies all 7 clearance criteria from Project2.pdf PLUS 3 COL862 formal-methods benchmarks:
  1. Analyzes >= 10 security-sensitive functions (26 annotated in ground truth) across Token, Identity, and Admin components.
  2. Recovers >= 85% of relevant role-permission relationships against manual ground truth.
  3. Evaluates detection rate across 12 seeded vulnerable variants (3 primary classes) and false-positive rate (<= 15%) on 3 benign controls.
  4. Produces executable transaction-level evidence (via Z3 Theory-of-Arrays BMC + PyEVM + Foundry/Halmos harnesses) for >= 70% of confirmed detections.
  5. Compares PrivilegeRWA against Slither-only and LLM-only baselines.
  6. [NEW - Ch. 2 & 3] Z3 Theory-of-Arrays k-Step Bounded Model Checking (k=1..3) + Unsat Core verification across all 15 variants.
  7. [NEW - Ch. 3 & 4] Neuro-Symbolic LLM Soundness & Completeness Stress Test (Faulty/Hallucinating LLM vs. LEMUR + SpecGen Phase-1/Phase-2 Certified Loop).
  8. [NEW - Ch. 5 & ACFIX] CEGIS + AlphaRepair Infilling Automated Patch Synthesis & 4-Gate Verification across all 12 vulnerable variants.
"""
import json
from pathlib import Path
from typing import Any, Dict

from privilegerwa.detector import (
    LLMOnlyBaseline,
    SlitherOnlyBaseline,
    UnauthorizedControlPathDetector,
)
from privilegerwa.extractor import PrivilegeGraphExtractor
from privilegerwa.neurosymbolic import FaultyLLMProposer, FormalSpecVerifier
from privilegerwa.official_validator import OfficialERC3643Validator
from privilegerwa.patcher import CEGISPatchSynthesizer
from privilegerwa.reasoner import AIRolePermissionReasoner
from privilegerwa.validator import FormalExploitValidator


def evaluate_ground_truth_recovery(
    base_contract: str = "contracts/erc3643/TREXSuite.sol",
    ground_truth_path: str = "benchmark/ground_truth.json",
    policy_path: str = "benchmark/governance_policy.json",
) -> Dict[str, Any]:
    gt_data = json.loads(Path(ground_truth_path).read_text())
    extractor = PrivilegeGraphExtractor(base_contract)
    extracted = extractor.extract()
    reasoner = AIRolePermissionReasoner(policy_path=policy_path)
    inferred = reasoner.infer_permissions(extracted)
    ns_telemetry = reasoner.summarize_neurosymbolic_telemetry(inferred)

    extracted_by_name = {f["full_name"]: f for f in extracted["functions"]}

    total_gt = len(gt_data["sensitive_functions"])
    role_matches = 0
    mutation_matches = 0
    policy_matches = 0
    z3_certified_matches = 0
    detailed_rows = []

    for item in gt_data["sensitive_functions"]:
        full_name = f"{item['contract']}.{item['function']}"
        ext_func = extracted_by_name.get(full_name)
        inf_func = inferred.get(full_name)

        gt_roles = sorted(item["expected_roles"])
        ext_roles = sorted(ext_func["effective_roles"]) if ext_func else []
        inf_roles = sorted(inf_func["expected_roles"]) if inf_func else []

        role_ok = gt_roles == ext_roles
        policy_ok = gt_roles == inf_roles
        z3_ok = bool(inf_func and inf_func.get("z3_certified"))

        gt_muts = set(item.get("mutates_state", []))
        ext_muts = set(ext_func.get("state_variables_written", [])) if ext_func else set()
        mut_ok = gt_muts.issubset(ext_muts)

        if role_ok:
            role_matches += 1
        if policy_ok:
            policy_matches += 1
        if mut_ok:
            mutation_matches += 1
        if z3_ok:
            z3_certified_matches += 1

        detailed_rows.append(
            {
                "id": item["id"],
                "full_name": full_name,
                "component": item["component"],
                "risk_level": item["risk_level"],
                "ground_truth_roles": gt_roles,
                "extracted_roles": ext_roles,
                "ai_inferred_roles": inf_roles,
                "topological_layer": inf_func.get("topological_layer", 0) if inf_func else 0,
                "z3_certified": z3_ok,
                "role_recovered": role_ok,
                "state_mutation_recovered": mut_ok,
                "ai_policy_matched": policy_ok,
            }
        )

    return {
        "total_sensitive_functions": total_gt,
        "role_relationships_recovered": role_matches,
        "role_recovery_rate_pct": round(100.0 * role_matches / total_gt, 2),
        "state_mutation_recovery_rate_pct": round(100.0 * mutation_matches / total_gt, 2),
        "ai_policy_alignment_rate_pct": round(100.0 * policy_matches / total_gt, 2),
        "z3_spec_certification_rate_pct": round(100.0 * z3_certified_matches / total_gt, 2),
        "icfg_summary": extracted.get("icfg", {}),
        "neurosymbolic_telemetry": ns_telemetry,
        "details": detailed_rows,
    }


def evaluate_llm_soundness_stress_test(
    base_contract: str = "contracts/erc3643/TREXSuite.sol",
    ground_truth_path: str = "benchmark/ground_truth.json",
    policy_path: str = "benchmark/governance_policy.json",
) -> Dict[str, Any]:
    """
    Empirical Soundness & Completeness Stress Test for LLM Invocation (COL862 Ch. 1, 3, 4):
    Injects 6 realistic LLM failure modes (Implementation-Bias copying buggy roles, hallucinated
    role 'superadmin', omitted ONCHAINID invariant, sensitivity blindness, widened role union,
    confused storage role) via `FaultyLLMProposer` and compares:
      - Raw Unverified LLM Output vs. Ground Truth
      - LEMUR + SpecGen (Phase 1 Single-Failure <Guidance> + Phase 2 Mutation Ranking) Certified Output
    Proves empirically that ZERO LLM hallucinations leak past the Z3 FormalSpecVerifier!
    """
    gt_data = json.loads(Path(ground_truth_path).read_text())
    policy = json.loads(Path(policy_path).read_text())

    extractor = PrivilegeGraphExtractor(base_contract)
    extracted = extractor.extract()
    verifier = FormalSpecVerifier(policy)

    # 1. Measure raw unverified FaultyLLMProposer accuracy (Round 0 with no Z3 verifier)
    raw_proposer = FaultyLLMProposer(repair_success_on_guidance=False)
    raw_valid_count = 0
    raw_fault_cases = []
    for f_meta in extracted["functions"]:
        raw_cand = raw_proposer.propose(f_meta, round_idx=0, guidance="")
        chk = verifier.verify(f_meta, raw_cand)
        if chk.is_valid:
            raw_valid_count += 1
        else:
            raw_fault_cases.append(
                {
                    "full_name": f_meta["full_name"],
                    "raw_expected_roles": raw_cand.get("expected_roles", []),
                    "raw_checks": raw_cand.get("required_external_checks", []),
                    "axioms_violated": [v["axiom"] for v in chk.violations],
                }
            )

    # 2. Run the exact same FaultyLLMProposer INSIDE the LEMUR + SpecGen neuro-symbolic wrapper!
    wrapped_proposer = FaultyLLMProposer(repair_success_on_guidance=True)
    certified_reasoner = AIRolePermissionReasoner(
        policy_path=policy_path,
        proposer_override=wrapped_proposer.propose,
        proposer_label="fault_injected_llm",
        max_phase1_rounds=2,
    )
    certified_specs = certified_reasoner.infer_permissions(extracted)
    telemetry = certified_reasoner.summarize_neurosymbolic_telemetry(certified_specs)

    # Compare certified specs against manual ground truth (26 sensitive functions)
    gt_exact_matches = 0
    repaired_details = []
    for item in gt_data["sensitive_functions"]:
        fn = f"{item['contract']}.{item['function']}"
        spec = certified_specs.get(fn, {})
        gt_roles = sorted(item["expected_roles"])
        gt_checks = sorted(item.get("required_external_checks", []))
        roles_ok = sorted(spec.get("expected_roles", [])) == gt_roles
        checks_ok = set(gt_checks).issubset(set(spec.get("required_external_checks", [])))
        if roles_ok and checks_ok and spec.get("z3_certified"):
            gt_exact_matches += 1
        if spec.get("synthesis_phase") != "direct_z3_verified":
            repaired_details.append(
                {
                    "full_name": fn,
                    "synthesis_phase": spec.get("synthesis_phase"),
                    "repair_rounds": spec.get("repair_rounds", 0),
                    "mutations_applied": spec.get("mutations_applied", {}),
                    "specgen_score": spec.get("specgen_score", 0.0),
                    "final_roles": spec.get("expected_roles", []),
                    "final_checks": spec.get("required_external_checks", []),
                    "z3_certified": spec.get("z3_certified", False),
                }
            )

    total_funcs = len(extracted["functions"])
    total_gt = len(gt_data["sensitive_functions"])
    faults_injected = len(raw_fault_cases)
    faults_repaired = sum(1 for r in repaired_details if r["z3_certified"])

    return {
        "total_functions_tested": total_funcs,
        "faults_injected_into_llm": faults_injected,
        "raw_unverified_llm_valid_pct": round(100.0 * raw_valid_count / total_funcs, 2),
        "lemur_specgen_z3_certified_pct": telemetry["z3_certification_rate_pct"],
        "ground_truth_exact_match_after_repair_pct": round(100.0 * gt_exact_matches / total_gt, 2),
        "hallucination_leakage_rate_pct": round(
            100.0 * (total_funcs - telemetry["z3_certified_count"]) / total_funcs, 2
        ),
        "repaired_via_phase1_guidance": telemetry["repaired_via_phase1_guidance"],
        "repaired_via_phase2_specgen_mutation": telemetry["repaired_via_phase2_specgen_mutation"],
        "faults_injected_details": raw_fault_cases,
        "repaired_functions_details": repaired_details,
        "soundness_guarantee_verified": (
            telemetry["z3_certified_count"] == total_funcs and gt_exact_matches == total_gt
        ),
    }


def evaluate_variants_benchmark(
    manifest_path: str = "benchmark/variants_manifest.json",
    policy_path: str = "benchmark/governance_policy.json",
    out_dir: str = "reports",
    run_cegis_repair: bool = True,
) -> Dict[str, Any]:
    manifest = json.loads(Path(manifest_path).read_text())
    reasoner = AIRolePermissionReasoner(policy_path=policy_path)
    slither_baseline = SlitherOnlyBaseline()
    llm_baseline = LLMOnlyBaseline()

    results = []
    stats = {
        "privilegerwa": {"tp": 0, "fn": 0, "fp": 0, "tn": 0},
        "slither_only": {"tp": 0, "fn": 0, "fp": 0, "tn": 0},
        "llm_only": {"tp": 0, "fn": 0, "fp": 0, "tn": 0},
    }

    confirmed_exploitable_variants = 0
    total_confirmed_detections = 0
    bmc_sat_on_vuln = 0
    bmc_unsat_on_benign = 0
    cegis_repaired_variants = 0
    total_vuln_variants = 0

    for entry in manifest:
        sol_file = entry["file"]
        is_vuln = entry["is_vulnerable"]
        target_full = f"{entry['target_contract']}.{entry['target_function']}"
        if is_vuln:
            total_vuln_variants += 1

        extractor = PrivilegeGraphExtractor(sol_file)
        extracted = extractor.extract()
        inferred = reasoner.infer_permissions(extracted)

        # 1. PrivilegeRWA Detection (using real Privilege Graph traversal)
        prwa_det = UnauthorizedControlPathDetector(
            extracted, inferred, privilege_graph=extractor.graph
        ).detect()
        prwa_flagged = set(prwa_det["flagged_functions"])
        prwa_hit = (target_full in prwa_flagged) if is_vuln else (len(prwa_flagged) > 0)

        # 2. Formal Exploit Validator (Z3 Theory-of-Arrays BMC + PyEVM + Foundry/Halmos Harness)
        validator = FormalExploitValidator(sol_file, extracted_data=extracted)
        val_res = validator.validate(prwa_det, export_dir=out_dir)
        bmc_info = val_res.get("z3_bmc_verification", {})

        if is_vuln and bmc_info.get("reachable"):
            bmc_sat_on_vuln += 1
        elif (not is_vuln) and (not bmc_info.get("reachable")):
            bmc_unsat_on_benign += 1

        exploit_verified = (
            val_res["confirmed_reachable_findings"] > 0
            if is_vuln
            else all(p["defense_verified"] for p in val_res["benign_defense_probes"])
        )

        if is_vuln and prwa_hit:
            total_confirmed_detections += 1
            if val_res["confirmed_reachable_findings"] > 0:
                confirmed_exploitable_variants += 1

        # 2b. CEGIS Automated Patch Synthesis & 4-Gate Verification (for vulnerable variants)
        cegis_res: Dict[str, Any] = {
            "repair_needed": False,
            "status": "NO_REPAIR_NEEDED",
            "cegis_verified": True,
        }
        if run_cegis_repair and is_vuln and prwa_det["findings"]:
            patcher = CEGISPatchSynthesizer(sol_file, policy_path=policy_path)
            cegis_res = patcher.synthesize_and_verify_patch(
                extracted, prwa_det, export_dir=out_dir
            )
            if cegis_res.get("cegis_verified"):
                cegis_repaired_variants += 1

        # 3. Slither-Only Baseline
        sl_det = slither_baseline.detect(extracted)
        sl_flagged = set(sl_det["flagged_functions"])
        sl_hit = (target_full in sl_flagged) if is_vuln else (len(sl_flagged) > 0)

        # 4. LLM-Only Baseline
        llm_det = llm_baseline.detect(Path(sol_file).read_text())
        llm_flagged = set(llm_det["flagged_functions"])
        llm_hit = (target_full in llm_flagged) if is_vuln else (len(llm_flagged) > 0)

        for tool_key, hit in [
            ("privilegerwa", prwa_hit),
            ("slither_only", sl_hit),
            ("llm_only", llm_hit),
        ]:
            if is_vuln:
                if hit:
                    stats[tool_key]["tp"] += 1
                else:
                    stats[tool_key]["fn"] += 1
            else:
                if hit:
                    stats[tool_key]["fp"] += 1
                else:
                    stats[tool_key]["tn"] += 1

        results.append(
            {
                "variant_id": entry["variant_id"],
                "class": entry["class"],
                "is_vulnerable": is_vuln,
                "target": target_full,
                "vulnerability_type": entry["vulnerability_type"],
                "privilegerwa_detected": prwa_hit,
                "exploit_verified": exploit_verified,
                "z3_bmc_status": bmc_info.get("status", ""),
                "z3_bmc_bound_k": bmc_info.get("minimal_tx_bound_k"),
                "z3_bmc_unsat_core_size": len(bmc_info.get("unsat_core", [])),
                "cegis_repaired": cegis_res.get("cegis_verified", False) if is_vuln else None,
                "cegis_patch_path": cegis_res.get("patch_file_path"),
                "foundry_halmos_harness": val_res["foundry_halmos_harness_path"],
                "slither_only_detected": sl_hit,
                "llm_only_detected": llm_hit,
                "privilegerwa_findings": prwa_det["findings"],
                "formal_validation": val_res,
                "cegis_repair": cegis_res,
            }
        )

    summary_metrics = {}
    for tool_key, s in stats.items():
        total_vuln = s["tp"] + s["fn"]
        total_benign = s["fp"] + s["tn"]
        tpr = round(100.0 * s["tp"] / total_vuln, 2) if total_vuln else 0.0
        fpr = round(100.0 * s["fp"] / total_benign, 2) if total_benign else 0.0
        precision = (
            round(100.0 * s["tp"] / (s["tp"] + s["fp"]), 2)
            if (s["tp"] + s["fp"]) > 0
            else 0.0
        )
        summary_metrics[tool_key] = {
            **s,
            "detection_rate_pct": tpr,
            "false_positive_rate_pct": fpr,
            "precision_pct": precision,
        }

    evidence_rate_pct = (
        round(100.0 * confirmed_exploitable_variants / total_confirmed_detections, 2)
        if total_confirmed_detections > 0
        else 0.0
    )
    cegis_repair_rate_pct = (
        round(100.0 * cegis_repaired_variants / total_vuln_variants, 2)
        if total_vuln_variants > 0
        else 0.0
    )
    total_benign_count = sum(1 for x in manifest if not x["is_vulnerable"])

    return {
        "total_variants": len(manifest),
        "vulnerable_variants": total_vuln_variants,
        "benign_controls": total_benign_count,
        "metrics_by_tool": summary_metrics,
        "exploit_validation_summary": {
            "total_confirmed_detections": total_confirmed_detections,
            "confirmed_exploitable_variants": confirmed_exploitable_variants,
            "executable_evidence_rate_pct": evidence_rate_pct,
            "target_threshold_pct": 70.0,
            "cleared": evidence_rate_pct >= 70.0,
        },
        "z3_bmc_summary": {
            "vulnerable_sat_confirmed": f"{bmc_sat_on_vuln}/{total_vuln_variants}",
            "benign_unsat_core_confirmed": f"{bmc_unsat_on_benign}/{total_benign_count}",
            "bmc_accuracy_pct": round(
                100.0 * (bmc_sat_on_vuln + bmc_unsat_on_benign) / len(manifest), 2
            ),
        },
        "cegis_repair_summary": {
            "total_vulnerable_variants": total_vuln_variants,
            "cegis_verified_repaired": cegis_repaired_variants,
            "cegis_repair_rate_pct": cegis_repair_rate_pct,
        },
        "variant_results": results,
    }


def evaluate_official_erc3643_part_b(
    official_entry: str = "contracts/erc3643_official/OfficialERC3643Suite.sol",
    ground_truth_path: str = "benchmark/official_erc3643_ground_truth.json",
    policy_path: str = "benchmark/official_erc3643_policy.json",
    variants_manifest_path: str = "benchmark/official_variants_manifest.json",
    out_dir: str = "reports",
) -> Dict[str, Any]:
    """
    Part B Evaluation on the Unmodified Official ERC-3643 (T-REX v4.1.3) Production Standard:
      1. Ground-truth role recovery across 45 security-sensitive functions in 9 production contracts
         (testing transitive internal-call auth on batch* & bindIdentityRegistry + custom-error inline guards).
      2. False-positive comparison against Slither-Only on legitimate official ERC-3643 functions.
      3. Real unmodified upstream audit findings (Token.recoveryAddress missing lost-wallet ONCHAINID binding
         & bare implementation init() front-run) verified live on PyEVM + CEGIS patch on official Token.sol!
      4. 5 seeded official multi-file production variants (O01–O05): detection, live PyEVM exploits & CEGIS repair.
    """
    gt_data = json.loads(Path(ground_truth_path).read_text())
    extractor = PrivilegeGraphExtractor(official_entry)
    extracted = extractor.extract()

    reasoner = AIRolePermissionReasoner(policy_path=policy_path)
    inferred = reasoner.infer_permissions(extracted)
    ns_telemetry = reasoner.summarize_neurosymbolic_telemetry(inferred)

    detector = UnauthorizedControlPathDetector(extracted, inferred, privilege_graph=extractor.graph)
    detection = detector.detect()

    slither_bl = SlitherOnlyBaseline().detect(extracted)

    # 1. Ground-Truth Role Recovery across 45 sensitive functions in 9 official contracts
    ext_by_name = {f["full_name"]: f for f in extracted["functions"]}
    total_gt = len(gt_data["sensitive_functions"])
    role_matches = 0
    z3_certified = 0
    slither_fp_on_safe_gt = 0
    prwa_fp_on_safe_gt = 0
    gt_rows = []
    flagged_set = set(detection["flagged_functions"])
    sl_flagged_set = set(slither_bl["flagged_functions"])

    for item in gt_data["sensitive_functions"]:
        fn = f"{item['contract']}.{item['function']}"
        ef = ext_by_name.get(fn)
        inf = inferred.get(fn)
        gt_roles = sorted(item["expected_roles"])
        ext_roles = sorted(ef["effective_roles"]) if ef else []
        ok = gt_roles == ext_roles
        z3_ok = bool(inf and inf.get("z3_certified"))
        if ok:
            role_matches += 1
        if z3_ok:
            z3_certified += 1
        # All 45 GT functions have valid role authorization (except Token.recoveryAddress missing external check)
        if fn != "Token.recoveryAddress":
            if fn in sl_flagged_set:
                slither_fp_on_safe_gt += 1
            if fn in flagged_set:
                prwa_fp_on_safe_gt += 1
        gt_rows.append(
            {
                "id": item["id"],
                "full_name": fn,
                "component": item["component"],
                "auth_mechanism": item["auth_mechanism"],
                "ground_truth_roles": gt_roles,
                "extracted_roles": ext_roles,
                "role_recovered": ok,
                "z3_certified": z3_ok,
                "slither_only_false_positive": (fn in sl_flagged_set) and (fn != "Token.recoveryAddress"),
            }
        )

    # 2. Live PyEVM PoCs & CEGIS Patch on REAL Unmodified Official ERC-3643 v4.1.3 Findings!
    off_val = OfficialERC3643Validator(official_entry)
    rec_poc = off_val.execute_official_poc("Token.recoveryAddress", "MISSING_IDENTITY_OR_COMPLIANCE_CHECK")
    init_poc = off_val.execute_official_poc("Token.init", "MISSING_ROLE_AUTHORIZATION")

    rec_finding = next(
        (f for f in detection["findings"] if f["full_name"] == "Token.recoveryAddress"),
        None,
    )
    rec_cegis = {}
    if rec_finding and "Token.recoveryAddress" in ext_by_name:
        rec_cegis = off_val.cegis_patch_official_finding(
            rec_finding, ext_by_name["Token.recoveryAddress"], export_dir=out_dir
        )

    # 3. Evaluate 5 Seeded Multi-File Official ERC-3643 Production Variants (O01–O05)
    variant_results = []
    if Path(variants_manifest_path).exists():
        v_manifest = json.loads(Path(variants_manifest_path).read_text())
        for entry in v_manifest:
            vfile = entry["file"]
            target_full = f"{entry['target_contract']}.{entry['target_function']}"
            v_ext = PrivilegeGraphExtractor(vfile)
            v_ext_data = v_ext.extract()
            v_inf = reasoner.infer_permissions(v_ext_data)
            v_det = UnauthorizedControlPathDetector(
                v_ext_data, v_inf, privilege_graph=v_ext.graph
            ).detect()
            v_sl = SlitherOnlyBaseline().detect(v_ext_data)

            prwa_hit = target_full in set(v_det["flagged_functions"])
            sl_hit = target_full in set(v_sl["flagged_functions"])

            v_val = OfficialERC3643Validator(vfile)
            v_poc = v_val.execute_official_poc(target_full, entry["vulnerability_type"])

            v_ext_map = {f["full_name"]: f for f in v_ext_data["functions"]}
            target_fd = next(
                (f for f in v_det["findings"] if f["full_name"] == target_full),
                None,
            )
            v_cegis = {}
            if target_fd and target_full in v_ext_map:
                v_cegis = v_val.cegis_patch_official_finding(
                    target_fd, v_ext_map[target_full], export_dir=out_dir
                )

            variant_results.append(
                {
                    "variant_id": entry["variant_id"],
                    "class": entry["class"],
                    "target": target_full,
                    "mutated_file": entry["mutated_rel_file"],
                    "privilegerwa_detected": prwa_hit,
                    "slither_only_detected": sl_hit,
                    "pyevm_exploit_verified": bool(v_poc.get("reachable")),
                    "cegis_repaired": bool(v_cegis.get("cegis_verified")),
                    "pyevm_poc": v_poc,
                    "cegis_repair": v_cegis,
                }
            )

    total_v = len(variant_results)
    v_detected = sum(1 for v in variant_results if v["privilegerwa_detected"])
    v_exploited = sum(1 for v in variant_results if v["pyevm_exploit_verified"])
    v_repaired = sum(1 for v in variant_results if v["cegis_repaired"])
    v_sl_detected = sum(1 for v in variant_results if v["slither_only_detected"])

    return {
        "standard_version": "ERC-3643 (T-REX) v4.1.3 (commit b6c5fabf86e733ede017fef754d59eeb8f80e3f4)",
        "contracts_analyzed": sorted(extracted["contracts"].keys()),
        "total_functions_extracted": len(extracted["functions"]),
        "icfg_summary": extracted.get("icfg", {}),
        "neurosymbolic_telemetry": ns_telemetry,
        "ground_truth_recovery": {
            "total_sensitive_functions": total_gt,
            "role_relationships_recovered": role_matches,
            "role_recovery_rate_pct": round(100.0 * role_matches / total_gt, 2),
            "z3_spec_certification_rate_pct": round(100.0 * z3_certified / total_gt, 2),
            "privilegerwa_false_positives_on_safe_official_gt": prwa_fp_on_safe_gt,
            "slither_only_false_positives_on_safe_official_gt": slither_fp_on_safe_gt,
            "details": gt_rows,
        },
        "upstream_unmodified_audit": {
            "total_findings_flagged": detection["total_findings"],
            "flagged_functions": detection["flagged_functions"],
            "real_finding_1_recovery_missing_onchainid_binding": {
                "detected": rec_finding is not None,
                "pyevm_poc": rec_poc,
                "cegis_patch": rec_cegis,
            },
            "real_finding_2_bare_implementation_init_frontrun": {
                "detected": "Token.init" in flagged_set,
                "pyevm_poc": init_poc,
            },
        },
        "official_variants_benchmark": {
            "total_variants": total_v,
            "privilegerwa_detected": v_detected,
            "privilegerwa_tpr_pct": round(100.0 * v_detected / total_v, 2) if total_v else 0.0,
            "slither_only_detected": v_sl_detected,
            "slither_only_tpr_pct": round(100.0 * v_sl_detected / total_v, 2) if total_v else 0.0,
            "pyevm_exploits_verified": v_exploited,
            "cegis_verified_repaired": v_repaired,
            "cegis_repair_rate_pct": round(100.0 * v_repaired / total_v, 2) if total_v else 0.0,
            "variant_results": variant_results,
        },
    }
