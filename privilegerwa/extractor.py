"""
Sub-part 1: Privilege Graph Extractor (Part A Reference + Part B Official ERC-3643 v4.1.3)
Parses Solidity contracts using Slither (auto-selecting solc 0.8.17 for official ERC-3643 v4.1.3
or 0.8.38 for Part A, with automatic multi-file remapping resolution) and constructs:
  1. Effective Privilege Graph (Role -> Function -> State Variable / Granted Role / Cross-Contract Sink)
  2. Sound CFG-Dominance-Aware Inline Authorization Guard Analysis (`require(...)` & Solidity 0.8 `if (...) revert`)
  3. Transitive Internal-Call Authorization Resolution (soundly resolving official `batch*`,
     `bindIdentityRegistry -> addAgent`, and `addAndUseTREXVersion -> addTREXVersion`)
  4. Interprocedural Call Graph (ICFG) with Tarjan SCC Condensation & AutoSpec Bottom-Up Topological Layers
  5. FM-Agent Caller-Expectation Mapping & Implementation-Blind Projection
  6. Multi-File AutoCodeRover / AlphaRepair AST Source-Line Localization for CEGIS Patch Synthesis
"""
import os
import re
import sys
from pathlib import Path
from typing import Any, Dict, List, Optional, Set, Tuple

import networkx as nx
from slither.slither import Slither

VENV_BIN = str(Path(sys.executable).parent.absolute())
VENV_ROOT = Path(VENV_BIN).parent
if VENV_BIN not in os.environ.get("PATH", ""):
    os.environ["PATH"] = f"{VENV_BIN}:{os.environ.get('PATH', '')}"
SOLC_BIN = str(Path(VENV_BIN) / "solc") if (Path(VENV_BIN) / "solc").exists() else "solc"


MODIFIER_TO_ROLE = {
    "onlyOwner": "owner",
    "onlyAgent": "agent",
    "onlyBoundIdentityRegistry": "bound_identity_registry",
    "onlyToken": "bound_token",
}

ROLE_STATE_VARIABLES = {
    "_owner": "owner",
    "_agents": "agent",
    "_boundIdentityRegistries": "bound_identity_registry",
    "_identityRegistries": "agent",
    "tokenBound": "bound_token",
    "_tokenBound": "bound_token",
    "_trustedIssuers": "trusted_issuer",
    "_deployers": "deployer",
}

REGISTRY_STATE_VARIABLES = {
    "identityRegistry": "IdentityRegistry",
    "_tokenIdentityRegistry": "IdentityRegistry",
    "compliance": "ModularCompliance",
    "_tokenCompliance": "ModularCompliance",
    "identityStorage": "IdentityRegistryStorage",
    "_tokenIdentityStorage": "IdentityRegistryStorage",
    "issuersRegistry": "TrustedIssuersRegistry",
    "_tokenIssuersRegistry": "TrustedIssuersRegistry",
    "topicsRegistry": "ClaimTopicsRegistry",
    "_tokenTopicsRegistry": "ClaimTopicsRegistry",
    "_currentVersion": "TREXImplementationAuthority",
    "_contracts": "TREXImplementationAuthority",
    "_implementationAuthority": "TREXImplementationAuthority",
}

# Core production contracts in official ERC-3643 v4.1.3 (skip vendored OZ/OnchainID utility proxies)
OFFICIAL_ERC3643_CONTRACTS: Set[str] = {
    "Token",
    "IdentityRegistry",
    "IdentityRegistryStorage",
    "ClaimTopicsRegistry",
    "TrustedIssuersRegistry",
    "ModularCompliance",
    "TREXFactory",
    "TREXGateway",
    "TREXImplementationAuthority",
}

# Cross-contract state dependencies linking storage/registry mutations to downstream token sinks
CROSS_CONTRACT_DEPENDENCIES = [
    # Part A (TREXToken)
    ("state:IdentityRegistryStorage._identities", "func:TREXToken.recoveryAddress", "feeds_identity_check"),
    ("state:IdentityRegistryStorage._identities", "func:TREXToken.forcedTransfer", "feeds_kyc_check"),
    ("state:IdentityRegistryStorage._identities", "func:TREXToken.mint", "feeds_kyc_check"),
    ("state:TREXToken.identityRegistry", "func:TREXToken.forcedTransfer", "gates_kyc"),
    ("state:TREXToken.identityRegistry", "func:TREXToken.mint", "gates_kyc"),
    ("state:TREXToken.identityRegistry", "func:TREXToken.recoveryAddress", "gates_identity"),
    ("state:TREXToken.compliance", "func:TREXToken.transfer", "gates_compliance"),
    ("state:TREXToken.compliance", "func:TREXToken.mint", "gates_compliance"),
    ("state:TrustedIssuersRegistry._trustedIssuers", "func:IdentityRegistry.registerIdentity", "gates_claims"),
    # Part B (Official ERC-3643 v4.1.3 Token & Proxy Authority)
    ("state:IdentityRegistryStorage._identities", "func:Token.recoveryAddress", "feeds_identity_check"),
    ("state:IdentityRegistryStorage._identities", "func:Token.forcedTransfer", "feeds_kyc_check"),
    ("state:IdentityRegistryStorage._identities", "func:Token.mint", "feeds_kyc_check"),
    ("state:Token._tokenIdentityRegistry", "func:Token.forcedTransfer", "gates_kyc"),
    ("state:Token._tokenIdentityRegistry", "func:Token.mint", "gates_kyc"),
    ("state:Token._tokenCompliance", "func:Token.transfer", "gates_compliance"),
    ("state:Token._tokenCompliance", "func:Token.mint", "gates_compliance"),
    ("state:TREXImplementationAuthority._currentVersion", "func:Token.forcedTransfer", "upgrades_proxy_logic"),
    ("state:TREXImplementationAuthority._contracts", "func:Token.forcedTransfer", "upgrades_proxy_logic"),
    ("state:TREXGateway._deployers", "func:TREXGateway.deployTREXSuite", "gates_deployment"),
]


def resolve_solc_config(target_path: str) -> Dict[str, Any]:
    """
    Auto-detects the appropriate `solc` binary version and import remappings for both
    Part A (`TREXSuite.sol`, pragma ^0.8.20) and Part B (`OfficialERC3643Suite.sol`, pragma 0.8.17).
    """
    tpath = Path(target_path).resolve()
    text = tpath.read_text()

    solc_bin = SOLC_BIN
    solc_remaps: List[str] = []
    solc_args = ""
    is_official = False

    # Detect exact pragma solidity 0.8.17 (official ERC-3643 v4.1.3)
    m = re.search(r"pragma\s+solidity\s+(?:=)?(\d+\.\d+\.\d+)\s*;", text)
    if m and m.group(1) == "0.8.17":
        cand_paths = [
            VENV_ROOT / ".solc-select/artifacts/solc-0.8.17/solc-0.8.17",
            Path.home() / ".solc-select/artifacts/solc-0.8.17/solc-0.8.17",
        ]
        for cp in cand_paths:
            if cp.exists():
                solc_bin = str(cp)
                break
        solc_args = "--optimize"

    # Auto-detect vendored @openzeppelin and @onchain-id directories (either local or in contracts/erc3643_official/vendor)
    project_root = Path(__file__).resolve().parent.parent
    candidate_vendor_dirs = [
        tpath.parent / "vendor",
        tpath.parent.parent / "vendor",
        project_root / "contracts/erc3643_official/vendor",
    ]
    if "erc3643_official" in str(tpath) or "official_variants" in str(tpath) or "OfficialERC3643" in tpath.name or "@openzeppelin" in text or "contracts/token/Token.sol" in text:
        is_official = True
        for vdir in candidate_vendor_dirs:
            if (vdir / "@openzeppelin").exists() and (vdir / "@onchain-id").exists():
                # Use absolute or cwd-relative paths that work with both solc and CryticCompile
                try:
                    rel_vdir = vdir.relative_to(Path.cwd())
                    vprefix = str(rel_vdir)
                except ValueError:
                    vprefix = str(vdir)
                solc_remaps = [
                    f"@openzeppelin/={vprefix}/@openzeppelin/",
                    f"@onchain-id/={vprefix}/@onchain-id/",
                ]
                break

    return {
        "solc_bin": solc_bin,
        "solc_remaps": solc_remaps,
        "solc_args": solc_args,
        "is_official_erc3643": is_official,
    }


class PrivilegeGraphExtractor:
    """
    Reconstructs the effective privilege graph, ICFG topological layers, and
    implementation-blind function projections across Part A and Part B (Official ERC-3643 v4.1.3) suites.
    """

    def __init__(self, target_path: str):
        self.target_path = str(Path(target_path).resolve())
        self.source_text = Path(self.target_path).read_text()
        self.source_lines = self.source_text.splitlines()
        self.solc_cfg = resolve_solc_config(self.target_path)
        self.is_official_erc3643 = self.solc_cfg["is_official_erc3643"]
        self._file_lines_cache: Dict[str, List[str]] = {self.target_path: self.source_lines}

        slither_kwargs: Dict[str, Any] = {"solc": self.solc_cfg["solc_bin"]}
        if self.solc_cfg["solc_remaps"]:
            slither_kwargs["solc_remaps"] = self.solc_cfg["solc_remaps"]
        if self.solc_cfg["solc_args"]:
            slither_kwargs["solc_args"] = self.solc_cfg["solc_args"]

        self.slither = Slither(self.target_path, **slither_kwargs)
        self.graph = nx.MultiDiGraph()
        self.call_graph = nx.DiGraph()
        self.contracts_data: Dict[str, Any] = {}
        self.functions_data: List[Dict[str, Any]] = []

    def extract(self) -> Dict[str, Any]:
        """
        Executes Slither analysis to build the Privilege Graph, ICFG topological order,
        and implementation-blind views, returning structured metadata.
        """
        for role_id in ["owner", "agent", "bound_identity_registry", "bound_token", "deployer", "public"]:
            self.graph.add_node(f"role:{role_id}", node_type="role", label=role_id)

        for contract in self.slither.contracts_derived:
            if contract.is_interface or contract.is_library:
                continue
            if self.is_official_erc3643 and contract.name not in OFFICIAL_ERC3643_CONTRACTS:
                continue
            self._extract_contract(contract)

        self._add_cross_contract_dependency_edges()
        icfg_summary = self._build_icfg_and_topological_layers()

        return {
            "target_path": self.target_path,
            "suite_edition": "official_erc3643_v4_1_3" if self.is_official_erc3643 else "reference_trex_suite",
            "contracts": self.contracts_data,
            "functions": self.functions_data,
            "icfg": icfg_summary,
            "graph_summary": {
                "num_nodes": self.graph.number_of_nodes(),
                "num_edges": self.graph.number_of_edges(),
            },
        }

    def _get_file_lines(self, file_path: str) -> List[str]:
        if file_path not in self._file_lines_cache:
            p = Path(file_path)
            if p.exists():
                self._file_lines_cache[file_path] = p.read_text().splitlines()
            else:
                self._file_lines_cache[file_path] = []
        return self._file_lines_cache[file_path]

    def _extract_source_slice(self, func) -> Tuple[str, int, int, str]:
        """
        Multi-file AST source localization (AutoCodeRover / AlphaRepair):
        Extracts (absolute_file_path, start_line, end_line, source_code) from the function's
        actual declaring file.
        """
        sm = getattr(func, "source_mapping", None)
        if sm and sm.lines:
            fpath = (
                getattr(sm.filename, "absolute", None)
                or getattr(sm.filename, "relative", None)
                or self.target_path
            )
            lines = self._get_file_lines(fpath)
            start_line = min(sm.lines)
            end_line = max(sm.lines)
            if lines and 1 <= start_line <= len(lines):
                snippet = "\n".join(lines[start_line - 1 : end_line])
                return fpath, start_line, end_line, snippet
        return self.target_path, 0, 0, ""

    def _extract_natspec(self, file_path: str, func_name: str, start_line: Optional[int] = None) -> str:
        """
        Extracts the NatSpec comment block immediately preceding a function declaration
        in its actual declaring file.
        """
        lines = self._get_file_lines(file_path)
        if start_line and start_line > 1 and lines:
            idx = start_line - 2
            while idx >= 0 and (
                lines[idx].strip() == ""
                or lines[idx].strip().startswith("//")
            ):
                idx -= 1
            if idx >= 0 and "*/" in lines[idx]:
                end_idx = idx
                while idx >= 0 and "/**" not in lines[idx]:
                    idx -= 1
                if idx >= 0 and "/**" in lines[idx]:
                    return "\n".join(lines[idx : end_idx + 1]).strip()

        full_text = "\n".join(lines) if lines else self.source_text
        pattern = re.compile(
            r"(/\*\*(?:(?!\*/)[\s\S])*?\*/)\s*function\s+" + re.escape(func_name) + r"\b"
        )
        matches = pattern.findall(full_text)
        if matches:
            return matches[-1].strip()
        return ""

    def _detect_inline_roles(self, func) -> Tuple[List[str], bool]:
        """
        Sound CFG-aware inline authorization guard detector:
        1. Recognizes `require(guard, ...)` AND Solidity 0.8 `if (!guard) revert CustomError();`
           (used throughout official ERC-3643 `TREXGateway`, `ModularCompliance`, `TREXImplementationAuthority`).
        2. Verifies precondition dominance: guard nodes must execute BEFORE state mutations.
        """
        inferred_roles: Set[str] = set()
        first_write_idx: Optional[int] = None
        last_guard_idx: Optional[int] = None

        # Also inspect bodies of custom/non-standard modifiers (e.g., `onlyOwnerOrAgent`)
        for mod in getattr(func, "modifiers", []):
            if mod.name in MODIFIER_TO_ROLE or mod.name in ("initializer", "whenNotPaused", "whenPaused"):
                continue
            for mnode in getattr(mod, "nodes", []):
                mexpr = str(mnode.expression) if mnode.expression else ""
                if not mexpr:
                    continue
                if "isAgent(msg.sender)" in mexpr or "_agents[msg.sender]" in mexpr or "_agents.has(msg.sender)" in mexpr:
                    inferred_roles.add("agent")
                if any(k in mexpr for k in ("msg.sender == _owner", "msg.sender == owner()", "_owner == msg.sender", "owner() == msg.sender", "msg.sender != _owner", "msg.sender != owner()")):
                    inferred_roles.add("owner")
                if "_boundIdentityRegistries[msg.sender]" in mexpr:
                    inferred_roles.add("bound_identity_registry")
                if "isDeployer(msg.sender)" in mexpr:
                    inferred_roles.add("deployer")

        nodes = list(func.nodes)
        for idx, node in enumerate(nodes):
            if node.state_variables_written and first_write_idx is None:
                first_write_idx = idx

            expr_str = str(node.expression) if node.expression else ""
            if not expr_str:
                continue

            is_require_node = (
                "require" in expr_str
                or "revert" in expr_str
                or node.contains_require_or_assert()
            )
            is_cond_revert = False
            if getattr(node, "type", None) and "IF" in str(node.type).upper():
                for son in getattr(node, "sons", []):
                    son_expr = str(son.expression) if son.expression else ""
                    son_type = str(getattr(son, "type", "")).upper()
                    if "revert" in son_expr.lower() or "THROW" in son_type:
                        is_cond_revert = True
                        break

            if is_require_node or is_cond_revert:
                matched_here = False
                if (
                    "isAgent(msg.sender)" in expr_str
                    or "_agents[msg.sender]" in expr_str
                    or "_agents.has(msg.sender)" in expr_str
                ):
                    inferred_roles.add("agent")
                    matched_here = True
                if (
                    "msg.sender == _owner" in expr_str
                    or "msg.sender == owner()" in expr_str
                    or "_owner == msg.sender" in expr_str
                    or "owner() == msg.sender" in expr_str
                    or "msg.sender != _owner" in expr_str
                    or "msg.sender != owner()" in expr_str
                    or "owner() != msg.sender" in expr_str
                ):
                    inferred_roles.add("owner")
                    matched_here = True
                if "_boundIdentityRegistries[msg.sender]" in expr_str:
                    inferred_roles.add("bound_identity_registry")
                    matched_here = True
                if (
                    "msg.sender == tokenBound" in expr_str
                    or "msg.sender != tokenBound" in expr_str
                    or "msg.sender == _tokenBound" in expr_str
                    or "msg.sender == _token" in expr_str
                ):
                    inferred_roles.add("bound_token")
                    matched_here = True
                if "isDeployer(msg.sender)" in expr_str:
                    inferred_roles.add("deployer")
                    matched_here = True

                if matched_here:
                    last_guard_idx = idx

        dominates_writes = True
        if inferred_roles and first_write_idx is not None and last_guard_idx is not None:
            if last_guard_idx > first_write_idx:
                dominates_writes = False
                return [], False

        return sorted(inferred_roles), dominates_writes

    def _detect_transitive_internal_roles(self, func, visited: Optional[Set[str]] = None) -> List[str]:
        """
        Transitive Internal-Call Authorization Analysis (critical for official ERC-3643 v4.1.3!):
        Resolves functions whose authorization is enforced via an internal call to a guarded
        helper or core entrypoint, e.g.:
          - `IdentityRegistryStorage.bindIdentityRegistry()` -> calls `addAgent()` (`onlyOwner`)
          - `Token.batchForcedTransfer()` -> calls `forcedTransfer()` (`onlyAgent`)
          - `Token.batchMint()` -> calls `mint()` (`onlyAgent`)
          - `TREXImplementationAuthority.addAndUseTREXVersion()` -> calls `addTREXVersion()` (`onlyOwner`)
          - `TREXGateway.batchDeployTREXSuite()` -> calls `deployTREXSuite()` (`deployer`)
        """
        if visited is None:
            visited = set()
        key = f"{func.contract.name}.{func.name}"
        if key in visited:
            return []
        visited.add(key)

        inherited_roles: Set[str] = set()
        for raw_ic in getattr(func, "internal_calls", []):
            # Slither 0.11 returns SlithIR `InternalCall` wrappers whose target is `.function`
            callee = getattr(raw_ic, "function", raw_ic)
            if not hasattr(callee, "modifiers") or not hasattr(callee, "nodes"):
                continue
            c_mods = [m.name for m in callee.modifiers]
            c_mod_roles = [MODIFIER_TO_ROLE[m] for m in c_mods if m in MODIFIER_TO_ROLE]
            c_inline_roles, _ = self._detect_inline_roles(callee)
            direct_callee_roles = set(c_mod_roles + c_inline_roles)
            if direct_callee_roles:
                inherited_roles.update(direct_callee_roles)
            else:
                inherited_roles.update(self._detect_transitive_internal_roles(callee, visited))

        return sorted(inherited_roles)

    def _detect_external_checks(self, func) -> List[str]:
        """
        Detects security-relevant external invariant checks across both Part A (`identityRegistry.*`)
        and Part B Official ERC-3643 v4.1.3 (`_tokenIdentityRegistry.*`, `_tokenCompliance.*`,
        `_onchainID.keyHasPurpose`).
        """
        checks: Set[str] = set()
        for node in func.nodes:
            expr_str = str(node.expression) if node.expression else ""
            if not expr_str:
                continue
            is_guard = (
                "require" in expr_str
                or "revert" in expr_str
                or node.contains_require_or_assert()
                or ("IF" in str(getattr(node, "type", "")).upper())
            )
            if not is_guard:
                continue
            if "identityRegistry.isVerified" in expr_str or "_tokenIdentityRegistry.isVerified" in expr_str:
                checks.add("identityRegistry.isVerified")
            if "identityRegistry.identity(" in expr_str or "_tokenIdentityRegistry.identity(" in expr_str:
                checks.add("identityRegistry.identity")
            if "compliance.canTransfer" in expr_str or "_tokenCompliance.canTransfer" in expr_str:
                checks.add("compliance.canTransfer")
            if "keyHasPurpose(" in expr_str:
                checks.add("onchainID.keyHasPurpose")
        return sorted(checks)

    @staticmethod
    def build_implementation_blind_view(func_record: Dict[str, Any]) -> Dict[str, Any]:
        """
        FM-Agent Insight I (Anti-Implementation-Bias Projection):
        Strips the function's actual modifiers, inline auth guards, transitive auth, and effective_roles
        so LLM-based expected-permission inference CANNOT echo buggy modifiers from the implementation.
        """
        return {
            "contract": func_record["contract"],
            "function": func_record["function"],
            "full_name": func_record["full_name"],
            "signature": func_record.get("signature", f"{func_record['function']}()"),
            "visibility": func_record["visibility"],
            "natspec": func_record.get("natspec", ""),
            "state_variables_written": func_record.get("state_variables_written", []),
            "state_variables_read": func_record.get("state_variables_read", []),
            "external_calls": func_record.get("external_calls", []),
            "grants_roles": func_record.get("grants_roles", []),
            "rebinds_registries": func_record.get("rebinds_registries", []),
            "callees": func_record.get("callees", []),
            "callers": func_record.get("callers", []),
        }

    def _extract_contract(self, contract) -> None:
        c_name = contract.name
        state_vars = [v.name for v in contract.state_variables]
        self.contracts_data[c_name] = {
            "name": c_name,
            "inheritance": [base.name for base in contract.inheritance],
            "state_variables": state_vars,
            "functions": [],
        }

        for sv in contract.state_variables:
            sv_node = f"state:{c_name}.{sv.name}"
            self.graph.add_node(
                sv_node,
                node_type="state_variable",
                contract=c_name,
                label=f"{c_name}.{sv.name}",
            )

        seen_func_names: Set[str] = set()
        for func in contract.functions:
            if func.is_constructor or func.is_fallback or func.is_receive:
                continue
            if not getattr(func, "is_implemented", True):
                continue
            if func.visibility not in ("public", "external"):
                continue
            if func.view or func.pure:
                continue
            if func.function_type.name == "VARIABLE":
                continue
            # Avoid duplicate inherited/overridden entries for the same concrete contract
            if func.name in seen_func_names:
                continue
            seen_func_names.add(func.name)

            modifiers = [m.name for m in func.modifiers]
            modifier_roles = [
                MODIFIER_TO_ROLE[m] for m in modifiers if m in MODIFIER_TO_ROLE
            ]
            inline_roles, guard_dominates_writes = self._detect_inline_roles(func)
            transitive_roles: List[str] = []
            if not modifier_roles and not inline_roles and "initializer" not in modifiers:
                transitive_roles = self._detect_transitive_internal_roles(func)

            effective_roles = sorted(set(modifier_roles + inline_roles + transitive_roles))
            if not effective_roles:
                effective_roles = ["public"]

            direct_written = [v.name for v in func.state_variables_written]
            transitive_written = [v.name for v in func.all_state_variables_written()]
            all_written = sorted(set(direct_written + transitive_written))

            # In official AgentRoleUpgradeable, `_agents.add(...)` uses library Roles.sol;
            # ensure `_agents` is reflected as written for addAgent / removeAgent
            if func.name in ("addAgent", "removeAgent") and "_agents" not in all_written:
                all_written.append("_agents")

            all_read = sorted(
                set(
                    [v.name for v in func.state_variables_read]
                    + [v.name for v in func.all_state_variables_read()]
                )
            )

            external_calls = []
            for ir_call in func.high_level_calls:
                target_contract, called_func = ir_call
                if hasattr(called_func, "name"):
                    external_calls.append(f"{target_contract.name}.{called_func.name}")
                elif hasattr(called_func, "function_name"):
                    external_calls.append(f"{target_contract.name}.{called_func.function_name}")

            for node in func.nodes:
                expr_str = str(node.expression) if node.expression else ""
                if any(
                    m in expr_str
                    for m in (
                        "identityStorage.addIdentityToStorage",
                        "identityStorage.modifyStoredIdentity",
                        "identityStorage.removeIdentityFromStorage",
                        "_tokenIdentityStorage.addIdentityToStorage",
                        "_tokenIdentityStorage.modifyStoredIdentity",
                        "_tokenIdentityStorage.removeIdentityFromStorage",
                    )
                ):
                    if "identityStorage" not in all_written and "_tokenIdentityStorage" not in all_written:
                        all_written.append("_tokenIdentityStorage" if self.is_official_erc3643 else "identityStorage")

            for ext_c in external_calls:
                if "IdentityRegistryStorage." in ext_c:
                    key_sv = "_tokenIdentityStorage" if self.is_official_erc3643 else "identityStorage"
                    if key_sv not in all_written and "identityStorage" not in all_written:
                        all_written.append(key_sv)

            external_checks = self._detect_external_checks(func)
            source_file, start_line, end_line, source_code = self._extract_source_slice(func)
            natspec = self._extract_natspec(source_file, func.name, start_line=start_line)

            grants_roles = []
            for sv_written in all_written:
                if sv_written in ROLE_STATE_VARIABLES:
                    r_g = ROLE_STATE_VARIABLES[sv_written]
                    if r_g not in grants_roles:
                        grants_roles.append(r_g)

            rebinds_registries = [
                sv_written
                for sv_written in all_written
                if sv_written in REGISTRY_STATE_VARIABLES
            ]

            params_sig = ", ".join(
                f"{p.type} {p.name}" for p in getattr(func, "parameters", [])
            )
            signature = f"{func.name}({params_sig})"

            func_node = f"func:{c_name}.{func.name}"
            self.graph.add_node(
                func_node,
                node_type="function",
                contract=c_name,
                function=func.name,
                label=f"{c_name}.{func.name}()",
                effective_roles=effective_roles,
                modifiers=modifiers,
            )

            for r in effective_roles:
                via = (
                    "modifier"
                    if r in modifier_roles
                    else (
                        "inline_guard"
                        if r in inline_roles
                        else ("transitive_internal_call" if r in transitive_roles else "unrestricted")
                    )
                )
                self.graph.add_edge(
                    f"role:{r}",
                    func_node,
                    edge_type="can_invoke",
                    via=via,
                )

            for sv_written in all_written:
                sv_node = f"state:{c_name}.{sv_written}"
                if sv_node not in self.graph:
                    self.graph.add_node(sv_node, node_type="state_variable", contract=c_name, label=f"{c_name}.{sv_written}")
                self.graph.add_edge(func_node, sv_node, edge_type="mutates")

            for granted_role in grants_roles:
                if "remove" not in func.name.lower() and "unbind" not in func.name.lower() and "renounce" not in func.name.lower():
                    self.graph.add_edge(
                        func_node,
                        f"role:{granted_role}",
                        edge_type="grants_role",
                    )

            for ext_c in sorted(set(external_calls)):
                self.graph.add_edge(func_node, f"func:{ext_c}", edge_type="calls_external")

            declaring_contract = (
                func.contract_declarer.name
                if getattr(func, "contract_declarer", None)
                else c_name
            )

            func_record = {
                "contract": c_name,
                "declaring_contract": declaring_contract,
                "function": func.name,
                "full_name": f"{c_name}.{func.name}",
                "signature": signature,
                "visibility": func.visibility,
                "modifiers": modifiers,
                "inline_roles": inline_roles,
                "transitive_roles": transitive_roles,
                "is_initializer": "initializer" in modifiers,
                "guard_dominates_writes": guard_dominates_writes,
                "effective_roles": effective_roles,
                "state_variables_read": all_read,
                "state_variables_written": all_written,
                "external_calls": sorted(set(external_calls)),
                "external_checks": external_checks,
                "grants_roles": grants_roles,
                "rebinds_registries": rebinds_registries,
                "natspec": natspec,
                "source_file": source_file,
                "source_start_line": start_line,
                "source_end_line": end_line,
                "source_code": source_code,
                "callees": [],
                "callers": [],
                "topological_layer": 0,
            }
            self.contracts_data[c_name]["functions"].append(func_record)
            self.functions_data.append(func_record)

    def _add_cross_contract_dependency_edges(self) -> None:
        for src, dst, edge_type in CROSS_CONTRACT_DEPENDENCIES:
            if src in self.graph and dst in self.graph:
                self.graph.add_edge(src, dst, edge_type=edge_type)

    def _build_icfg_and_topological_layers(self) -> Dict[str, Any]:
        func_by_name = {f["full_name"]: f for f in self.functions_data}
        for full_name in func_by_name:
            self.call_graph.add_node(full_name)

        # Map interface calls like `IIdentityRegistry.registerIdentity` -> `IdentityRegistry.registerIdentity`
        iface_map = {
            "IToken": "Token",
            "IIdentityRegistry": "IdentityRegistry",
            "IIdentityRegistryStorage": "IdentityRegistryStorage",
            "IClaimTopicsRegistry": "ClaimTopicsRegistry",
            "ITrustedIssuersRegistry": "TrustedIssuersRegistry",
            "IModularCompliance": "ModularCompliance",
            "ITREXFactory": "TREXFactory",
            "ITREXGateway": "TREXGateway",
            "ITREXImplementationAuthority": "TREXImplementationAuthority",
        }

        for f in self.functions_data:
            caller = f["full_name"]
            for ext_c in f.get("external_calls", []):
                target_fn = ext_c
                if "." in ext_c:
                    cname, fname = ext_c.split(".", 1)
                    if cname in iface_map:
                        target_fn = f"{iface_map[cname]}.{fname}"
                if target_fn in func_by_name and target_fn != caller:
                    self.call_graph.add_edge(caller, target_fn)

        for f in self.functions_data:
            fn = f["full_name"]
            f["callees"] = sorted(self.call_graph.successors(fn))
            f["callers"] = sorted(self.call_graph.predecessors(fn))

        sccs = list(nx.strongly_connected_components(self.call_graph))
        condensed = nx.condensation(self.call_graph, sccs)

        out_deg = {n: condensed.out_degree(n) for n in condensed.nodes()}
        remaining = set(condensed.nodes())
        layers_condensed: List[List[int]] = []

        while remaining:
            layer = sorted(n for n in remaining if out_deg[n] == 0)
            if not layer:
                layer = sorted(remaining)
            layers_condensed.append(layer)
            for n in layer:
                remaining.remove(n)
                for pred in condensed.predecessors(n):
                    if pred in remaining:
                        out_deg[pred] = max(0, out_deg[pred] - 1)

        bottom_up_layers: List[List[str]] = []
        topological_order: List[str] = []
        for layer_idx, c_nodes in enumerate(layers_condensed):
            members: List[str] = []
            for cn in c_nodes:
                scc_funcs = sorted(condensed.nodes[cn]["members"])
                for fn in scc_funcs:
                    func_by_name[fn]["topological_layer"] = layer_idx
                    members.append(fn)
            members = sorted(members)
            bottom_up_layers.append(members)
            topological_order.extend(members)

        for f in self.functions_data:
            f["implementation_blind_view"] = self.build_implementation_blind_view(f)

        return {
            "num_functions": len(self.functions_data),
            "num_call_edges": self.call_graph.number_of_edges(),
            "num_sccs": len(sccs),
            "bottom_up_layers": bottom_up_layers,
            "bottom_up_order": topological_order,
        }

    def to_mermaid(self, flagged_functions: Set[str] = None) -> str:
        flagged = flagged_functions or set()
        lines = ["flowchart LR"]
        lines.append("  classDef role fill:#1e3a8a,stroke:#93c5fd,color:#ffffff,font-weight:bold;")
        lines.append("  classDef safeFunc fill:#065f46,stroke:#6ee7b7,color:#ffffff;")
        lines.append("  classDef vulnFunc fill:#991b1b,stroke:#fca5a5,color:#ffffff,stroke-width:3px;")

        added_nodes = set()
        base_roles = ["owner", "agent", "bound_identity_registry", "public"]
        if self.is_official_erc3643:
            base_roles = ["owner", "agent", "deployer", "bound_token", "public"]

        for r in base_roles:
            r_id = f"ROLE_{r}"
            lines.append(f'  {r_id}(["Role: {r}"]):::role')
            added_nodes.add(r_id)

        for f in self.functions_data:
            full_name = f["full_name"]
            f_id = "F_" + full_name.replace(".", "_")
            style_cls = "vulnFunc" if full_name in flagged else "safeFunc"
            lines.append(f'  {f_id}["{full_name}()"]:::{style_cls}')

            for r in f["effective_roles"]:
                r_id = f"ROLE_{r}"
                if r_id not in added_nodes:
                    lines.append(f'  {r_id}(["Role: {r}"]):::role')
                    added_nodes.add(r_id)
                lines.append(f"  {r_id} -->|can_invoke| {f_id}")

            for granted in f["grants_roles"]:
                if "remove" not in f["function"].lower() and "unbind" not in f["function"].lower() and "renounce" not in f["function"].lower():
                    g_id = f"ROLE_{granted}"
                    if g_id in added_nodes:
                        lines.append(f"  {f_id} -.->|grants_role| {g_id}")

        return "\n".join(lines)

    def to_dot(self, flagged_functions: Set[str] = None) -> str:
        flagged = flagged_functions or set()
        lines = [
            "digraph PrivilegeRWA {",
            '  rankdir=LR;',
            '  node [fontname="Helvetica", fontsize=10];',
        ]
        for r in ["owner", "agent", "bound_identity_registry", "bound_token", "deployer", "public"]:
            lines.append(
                f'  "role:{r}" [label="Role: {r}", shape=ellipse, style=filled, fillcolor="#dbeafe", color="#1e40af"];'
            )
        for f in self.functions_data:
            full_name = f["full_name"]
            is_vuln = full_name in flagged
            fill = "#fee2e2" if is_vuln else "#dcfce7"
            border = "#b91c1c" if is_vuln else "#15803d"
            lines.append(
                f'  "func:{full_name}" [label="{full_name}()", shape=box, style="rounded,filled", fillcolor="{fill}", color="{border}"];'
            )
            for r in f["effective_roles"]:
                lines.append(f'  "role:{r}" -> "func:{full_name}" [label="invoke"];')
            for granted in f["grants_roles"]:
                if "remove" not in f["function"].lower() and "unbind" not in f["function"].lower() and "renounce" not in f["function"].lower():
                    lines.append(
                        f'  "func:{full_name}" -> "role:{granted}" [label="grants", style=dashed, color="#d97706"];'
                    )
        lines.append("}")
        return "\n".join(lines)
