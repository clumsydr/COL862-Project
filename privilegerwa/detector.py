"""
Sub-part 3: Unauthorized-Control Path Detector (Enhanced with Privilege Graph Traversal)
Explores single- and multi-transaction paths over the Slither-extracted Privilege Graph
that permit unauthorized forcedTransfer, minting, wallet recovery, or changes to critical
identity/compliance settings.
Also implements the Slither-only and LLM-only baselines (both deterministic offline proxy
and real naive zero-shot live-LLM review) for experimental comparison.
"""
import json
import re
from collections import deque
from typing import Any, Dict, List, Optional, Set, Tuple

import networkx as nx

from privilegerwa.neurosymbolic import MultiProviderLLMClient


# High-impact asset/compliance sink functions in ERC-3643 (Part A & Part B Official)
ASSET_IMPACT_SINKS: Set[str] = {
    "func:TREXToken.forcedTransfer",
    "func:TREXToken.mint",
    "func:TREXToken.recoveryAddress",
    "func:TREXToken.transfer",
    "func:Token.forcedTransfer",
    "func:Token.mint",
    "func:Token.recoveryAddress",
    "func:Token.transfer",
    "func:TREXGateway.deployTREXSuite",
}


class UnauthorizedControlPathDetector:
    """
    Combines Slither's extracted Privilege Graph with the Z3-certified AI Role-Permission Reasoner
    to detect direct authorization bugs, missing identity/compliance checks, and multi-transaction
    privilege escalation paths discovered via genuine graph traversal.
    """

    def __init__(
        self,
        extracted_data: Dict[str, Any],
        inferred_permissions: Dict[str, Dict[str, Any]],
        privilege_graph: Optional[nx.MultiDiGraph] = None,
    ):
        self.extracted_data = extracted_data
        self.inferred_permissions = inferred_permissions
        self.graph = privilege_graph
        self.func_by_name: Dict[str, Dict[str, Any]] = {
            f["full_name"]: f for f in extracted_data.get("functions", [])
        }

    def detect(self) -> Dict[str, Any]:
        findings: List[Dict[str, Any]] = []
        flagged_functions: Set[str] = set()

        for full_name, func_meta in self.func_by_name.items():
            expected_meta = self.inferred_permissions.get(full_name)
            if not expected_meta or not expected_meta.get("is_sensitive", False):
                continue

            effective_roles = set(func_meta.get("effective_roles", ["public"]))
            allowed_roles = set(expected_meta.get("allowed_roles_union", []))
            expected_primary = expected_meta.get("expected_roles", [])

            # 1. Check for unauthorized role access (missing modifier, non-dominating guard, or wrong role)
            unauthorized_roles = sorted(effective_roles - allowed_roles)
            if unauthorized_roles:
                flagged_functions.add(full_name)
                graph_chain = self._traverse_privilege_graph(full_name, unauthorized_roles[0])
                multi_tx_trace = self._synthesize_attack_trace(
                    func_meta, unauthorized_roles, expected_primary, graph_chain
                )
                vuln_type = (
                    "ROLE_CONFUSION_ESCALATION"
                    if "public" not in unauthorized_roles
                    else (
                        "MULTI_TX_PRIVILEGE_ESCALATION"
                        if len(multi_tx_trace) > 1
                        else "MISSING_ROLE_AUTHORIZATION"
                    )
                )
                findings.append(
                    {
                        "finding_id": f"PRWA-{len(findings) + 1:02d}",
                        "contract": func_meta["contract"],
                        "declaring_contract": func_meta.get("declaring_contract", func_meta["contract"]),
                        "function": func_meta["function"],
                        "full_name": full_name,
                        "severity": expected_meta.get("risk_level", "CRITICAL"),
                        "vulnerability_type": vuln_type,
                        "policy_rule_id": expected_meta.get("policy_rule_id", "UNKNOWN"),
                        "expected_roles": expected_primary,
                        "effective_roles": sorted(effective_roles),
                        "unauthorized_roles_exposed": unauthorized_roles,
                        "is_multi_tx": len(multi_tx_trace) > 1,
                        "graph_attack_chain": graph_chain,
                        "attack_trace": multi_tx_trace,
                        "spec_z3_certified": expected_meta.get("z3_certified", False),
                        "description": (
                            f"Function '{full_name}' is callable by {sorted(effective_roles)}, "
                            f"violating policy {expected_meta.get('policy_rule_id')} which restricts "
                            f"access to {expected_primary}."
                        ),
                        "mitigation": (
                            f"Restrict '{full_name}' to {expected_primary} by adding the "
                            f"appropriate access-control modifier (e.g., "
                            f"{'onlyOwner' if 'owner' in expected_primary else ('onlyAgent' if 'agent' in expected_primary else 'onlyBoundIdentityRegistry')})."
                        ),
                    }
                )

            # 2. Check for missing mandatory external identity/compliance invariant checks
            required_checks = set(expected_meta.get("required_external_checks", []))
            actual_checks = set(func_meta.get("external_checks", []))
            missing_checks = sorted(required_checks - actual_checks)
            if missing_checks:
                flagged_functions.add(full_name)
                findings.append(
                    {
                        "finding_id": f"PRWA-{len(findings) + 1:02d}",
                        "contract": func_meta["contract"],
                        "declaring_contract": func_meta.get("declaring_contract", func_meta["contract"]),
                        "function": func_meta["function"],
                        "full_name": full_name,
                        "severity": "CRITICAL",
                        "vulnerability_type": "MISSING_IDENTITY_OR_COMPLIANCE_CHECK",
                        "policy_rule_id": expected_meta.get("policy_rule_id", "POL-REC-01"),
                        "expected_roles": expected_primary,
                        "effective_roles": sorted(effective_roles),
                        "missing_checks": missing_checks,
                        "is_multi_tx": False,
                        "graph_attack_chain": [f"role:{sorted(effective_roles)[0]}", f"func:{full_name}"],
                        "attack_trace": [
                            f"Tx1 ({sorted(effective_roles)[0]}): Invoke {full_name}() bypassing verification check {missing_checks} to seize investor assets."
                        ],
                        "spec_z3_certified": expected_meta.get("z3_certified", False),
                        "description": (
                            f"Function '{full_name}' omits mandatory on-chain security check(s) "
                            f"{missing_checks} required by {expected_meta.get('policy_rule_id')}."
                        ),
                        "mitigation": (
                            f"Restore explicit `require(...)` verification calling {missing_checks} "
                            f"before executing state changes in '{full_name}'."
                        ),
                    }
                )

        return {
            "total_findings": len(findings),
            "flagged_functions": sorted(flagged_functions),
            "findings": findings,
        }

    def _traverse_privilege_graph(
        self, entry_full_name: str, attacker_role: str
    ) -> List[str]:
        """
        Performs BFS over the Slither-extracted Privilege Graph starting from
        `role:<attacker_role> -> func:<entry_full_name>` to find the shortest escalation
        chain reaching an asset-control or compliance sink (e.g., `TREXToken.forcedTransfer`,
        `TREXToken.recoveryAddress`, `TREXToken.transfer`).
        """
        entry_node = f"func:{entry_full_name}"
        role_node = f"role:{attacker_role}"
        if self.graph is None or entry_node not in self.graph:
            return [role_node, entry_node]

        # If entry point is already an asset sink, direct 1-hop path
        if entry_node in ASSET_IMPACT_SINKS:
            return [role_node, entry_node]

        allowed_edge_types = {
            "grants_role",
            "can_invoke",
            "mutates",
            "feeds_identity_check",
            "feeds_kyc_check",
            "gates_kyc",
            "gates_identity",
            "gates_compliance",
            "calls_external",
        }

        queue: deque[Tuple[str, List[str]]] = deque([(entry_node, [role_node, entry_node])])
        visited: Set[str] = {role_node, entry_node}

        while queue:
            curr, path = queue.popleft()
            if len(path) > 7:
                continue
            for _, nxt, edata in self.graph.out_edges(curr, data=True):
                etype = edata.get("edge_type", "")
                if etype not in allowed_edge_types:
                    continue
                if nxt in visited:
                    continue
                # Avoid hopping backward through unprivileged public role
                if nxt == "role:public":
                    continue
                new_path = path + [f"--[{etype}]-->", nxt]
                if nxt in ASSET_IMPACT_SINKS:
                    return new_path
                visited.add(nxt)
                queue.append((nxt, new_path))

        return [role_node, entry_node]

    def _synthesize_attack_trace(
        self,
        entry_func: Dict[str, Any],
        unauthorized_roles: List[str],
        expected_roles: List[str],
        graph_chain: Optional[List[str]] = None,
    ) -> List[str]:
        """
        Constructs a concrete single- or multi-transaction attack path guided by the
        BFS Privilege Graph escalation chain from the unauthorized entry point to the sink.
        """
        attacker_role = unauthorized_roles[0]
        full_name = entry_func["full_name"]
        f_name = entry_func["function"]
        grants = entry_func.get("grants_roles", [])
        rebinds = entry_func.get("rebinds_registries", [])
        chain_str = " ".join(graph_chain or [])

        # Case A: Graph path shows entry point grants a privileged role (e.g., addAgent, bindIdentityRegistry)
        token_name = "Token" if entry_func["contract"] in ("Token", "TREXFactory", "TREXGateway", "TREXImplementationAuthority") or "Token.forcedTransfer" in self.func_by_name else "TREXToken"
        if ("grants_role" in chain_str or "agent" in grants) and "agent" in grants and "remove" not in f_name.lower() and "unbind" not in f_name.lower():
            return [
                f"Tx1 ({attacker_role}): Call {full_name}(attacker) to self-grant 'agent' role",
                f"Tx2 (attacker as agent): Call {token_name}.forcedTransfer(victim, attacker, balance) or {token_name}.mint(attacker, amount)",
            ]
        if ("grants_role" in chain_str or "bound_identity_registry" in grants) and "bound_identity_registry" in grants and "unbind" not in f_name.lower():
            return [
                f"Tx1 ({attacker_role}): Call {full_name}(attacker) to bind attacker as authorized IdentityRegistry",
                f"Tx2 (attacker as bound_identity_registry): Call IdentityRegistryStorage.modifyStoredIdentity(victim, attackerOnchainID)",
                f"Tx3 (agent): Trigger {token_name}.recoveryAddress(victim, attackerNewWallet, attackerOnchainID)",
            ]
        if "deployer" in grants and "remove" not in f_name.lower():
            return [
                f"Tx1 ({attacker_role}): Call {full_name}(attacker) to self-grant whitelisted 'deployer' role on TREXGateway",
                f"Tx2 (attacker as deployer): Call TREXGateway.deployTREXSuite(...) bypassing institutional deployment restrictions",
            ]

        # Case B: Proxy Implementation Authority takeover (Official ERC-3643 v4.1.3)
        if "_currentVersion" in rebinds or "_contracts" in rebinds or "upgrades_proxy_logic" in chain_str:
            return [
                f"Tx1 ({attacker_role}): Call {full_name}(maliciousVersion) to redirect TREXImplementationAuthority version pointer",
                f"Tx2 (proxy delegatecall): All ERC-3643 proxies (TokenProxy, IdentityRegistryProxy) execute attacker implementation logic",
            ]

        # Case C: Entry point rebinds core security registries (setIdentityRegistry, setCompliance)
        if "identityRegistry" in rebinds or "_tokenIdentityRegistry" in rebinds or "gates_kyc" in chain_str:
            return [
                f"Tx1 ({attacker_role}): Call {full_name}(maliciousIdentityRegistry) to swap out KYC verification contract",
                f"Tx2 (agent): Call {token_name}.forcedTransfer(victim, unverifiedAttacker, balance) or {token_name}.mint(unverifiedAttacker, amount)",
            ]
        if "compliance" in rebinds or "_tokenCompliance" in rebinds or "gates_compliance" in chain_str:
            return [
                f"Tx1 ({attacker_role}): Call {full_name}(permissiveCompliance) to disable transfer/holding limits",
                f"Tx2 (public): Call {token_name}.transfer(recipient, amountExceedingCap) bypassing regulatory caps",
            ]

        # Case D: Bare upgradeable implementation initialization front-running (Official ERC-3643 v4.1.3)
        if f_name == "init":
            return [
                f"Tx1 ({attacker_role}): Front-run {full_name}(...) on bare uninitialized implementation contract to seize contract ownership (_owner = attacker)",
            ]

        # Case E: Entry point corrupts identity records enabling wallet recovery hijack
        if f_name in ("modifyStoredIdentity", "registerIdentity") or "feeds_identity_check" in chain_str:
            return [
                f"Tx1 ({attacker_role}): Call {full_name}(victimWallet, attackerOnchainID) to spoof investor ONCHAINID binding",
                f"Tx2 (agent): Call {token_name}.recoveryAddress(victimWallet, attackerWallet, attackerOnchainID) to seize tokens",
            ]

        # Case F: Direct asset-control or registry mutation
        return [
            f"Tx1 ({attacker_role}): Directly invoke {full_name}(...) without required {expected_roles} authorization"
        ]


class SlitherOnlyBaseline:
    """
    Baseline 1: Slither-Only Access-Control Analysis.
    Uses purely syntactic modifier checks on state-mutating functions:
    - Flags functions mutating sensitive state if they lack any `only*` modifier.
    - Limitation 1: Raises false positives on inline `require(msg.sender == owner())` or `require(isAgent(msg.sender))` guards.
    - Limitation 2: Misses role confusion (e.g., `onlyAgent` used where `onlyOwner` is required in V05).
    - Limitation 3: Misses domain-specific invariant bugs (e.g., missing ONCHAINID check in V10).
    """

    def detect(self, extracted_data: Dict[str, Any]) -> Dict[str, Any]:
        findings = []
        flagged = set()
        for f in extracted_data.get("functions", []):
            f_name = f["function"]
            if f_name in ("transfer", "transferred", "created", "destroyed"):
                continue
            modifiers = f.get("modifiers", [])
            has_auth_modifier = any(m.startswith("only") for m in modifiers)
            if not has_auth_modifier and f.get("state_variables_written"):
                flagged.add(f["full_name"])
                findings.append(
                    {
                        "full_name": f["full_name"],
                        "vulnerability_type": "SLITHER_MISSING_MODIFIER",
                    }
                )
        return {"total_findings": len(findings), "flagged_functions": sorted(flagged), "findings": findings}


class LLMOnlyBaseline:
    """
    Baseline 2: Naive LLM-Only Contract Review (without Slither static call-graph/inheritance
    extraction, without Implementation-Blind stripping, and without LEMUR/SpecGen verification).
    Supports BOTH:
      - Reproducible deterministic offline proxy (default)
      - Real live zero-shot LLM review (`use_live_llm=True`) for empirical ablation.
    """

    def __init__(self, use_live_llm: bool = False, provider: str = "auto", model_name: Optional[str] = None):
        self.use_live_llm = use_live_llm
        self.llm_client = (
            MultiProviderLLMClient(provider=provider, model_name=model_name, temperature=0.2)
            if use_live_llm
            else None
        )

    def detect(self, source_text: str) -> Dict[str, Any]:
        if self.use_live_llm and self.llm_client and self.llm_client.is_available():
            live_res = self._detect_via_naive_live_llm(source_text)
            if live_res is not None:
                return live_res
        return self._detect_offline_proxy(source_text)

    def _detect_via_naive_live_llm(self, source_text: str) -> Optional[Dict[str, Any]]:
        """Single-shot naive LLM audit prompt (no Slither graph, no Z3 verification)."""
        sys_p = (
            "You are a Solidity auditor. Inspect the entire contract file and list any functions "
            "with access-control vulnerabilities. Return JSON: "
            '{"flagged_functions": ["ContractName.functionName", ...]}'
        )
        raw = self.llm_client.generate(sys_p, source_text, json_mode=True)
        if not raw:
            return None
        try:
            data = json.loads(raw)
        except json.JSONDecodeError:
            m = re.search(r"\{[\s\S]*\}", raw)
            if not m:
                return None
            try:
                data = json.loads(m.group(0))
            except json.JSONDecodeError:
                return None
        flagged = sorted(set(data.get("flagged_functions", [])))
        return {
            "total_findings": len(flagged),
            "flagged_functions": flagged,
            "findings": [
                {"full_name": fn, "vulnerability_type": "NAIVE_LIVE_LLM_REVIEW"}
                for fn in flagged
            ],
            "mode": f"live_llm:{self.llm_client.provider}:{self.llm_client.model_name}",
        }

    def _detect_offline_proxy(self, source_text: str) -> Dict[str, Any]:
        findings = []
        flagged = set()

        # Text-based heuristic modeling standalone LLM source review without Slither AST/IR
        checks = [
            ("TREXToken.forcedTransfer", "function forcedTransfer", "onlyAgent"),
            ("TREXToken.setAddressFrozen", "function setAddressFrozen", "onlyAgent"),
            ("TREXToken.mint", "function mint(", "onlyAgent"),
            ("TREXToken.setIdentityRegistry", "function setIdentityRegistry", "onlyOwner"),
            ("TREXToken.setCompliance", "function setCompliance", "onlyOwner"),
            ("TrustedIssuersRegistry.addTrustedIssuer", "function addTrustedIssuer", "onlyOwner"),
            ("TREXToken.recoveryAddress", "function recoveryAddress", "onlyAgent"),
            ("IdentityRegistry.registerIdentity", "function registerIdentity", "onlyAgent"),
            ("TREXToken.pause", "function pause()", "onlyAgent"),
        ]
        for full_name, sig, expected_mod in checks:
            idx = source_text.find(sig)
            if idx != -1:
                header = source_text[idx : idx + 220]
                brace_idx = header.find("{")
                if brace_idx != -1:
                    header = header[:brace_idx]
                if expected_mod not in header:
                    flagged.add(full_name)
                    findings.append(
                        {
                            "full_name": full_name,
                            "vulnerability_type": "LLM_TEXT_REVIEW_ANOMALY",
                        }
                    )
        return {
            "total_findings": len(findings),
            "flagged_functions": sorted(flagged),
            "findings": findings,
            "mode": "deterministic_offline_proxy",
        }
