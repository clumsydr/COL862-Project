"""
Sub-part 4a: Formal Exploit Validator (Enhanced with Z3 Theory-of-Arrays BMC & Unsat Cores)
1. Z3 Theory-of-Arrays Bounded Model Checker (COL862 Ch. 2.4, Ch. 2.11, Ch. 3.4):
   - Models ERC-3643 multi-contract storage (`_agents`, `_boundIdentityRegistries`, `_balances`,
     `_frozen`, `_identities`, `identityRegistry`, `compliance`, `_trustedIssuers`) using
     SMT Theory of Arrays (`z3.Array`, `Select`, `Store`).
   - Checks k-step Bounded Model Checking B_k = I(s_0) & /\\_{i=0}^{k-1} T(s_i, tx_i, s_{i+1}) & !phi_safe(s_k)
     for k = 1, 2, 3 transactions.
   - When SAT: automatically synthesizes the minimal k-step symbolic attack trace!
   - When UNSAT (safe contracts / benign controls / CEGIS-repaired contracts): extracts the
     minimal Z3 Unsat Core (`assert_and_track`) proving which exact guards block all k-step attacks!
2. Synthesizes Foundry (`test_Exploit_*`) and TRUE symbolic Halmos (`check_Reachability_*`) Solidity harnesses.
3. Compiles the target Solidity suite with `solc` and executes concrete multi-transaction exploit traces
   against an in-memory Ethereum Virtual Machine (`py-evm` / `eth-tester` via `web3.py`) to produce
   verifiable transaction-level evidence (tx hashes, gas used, block numbers, and pre/post state diffs).
"""
import json
import subprocess
from pathlib import Path
from typing import Any, Dict, List, Optional, Set

import z3
from eth_tester import EthereumTester, PyEVMBackend
from web3 import EthereumTesterProvider, Web3

from privilegerwa.extractor import SOLC_BIN

ONE_TOKEN = 10**18
INITIAL_VICTIM_BALANCE = 1000 * ONE_TOKEN


class Z3BoundedModelChecker:
    """
    SMT Theory-of-Arrays Bounded Model Checker (k = 1..3 transactions) for ERC-3643 RWA Suites.
    Uses McCarthy's Theory of Arrays (`Select`/`Store`) to encode on-chain Solidity mappings:
      - agents_t        : Array(Int, Bool)   [TREXToken._agents]
      - bound_reg_t     : Array(Int, Bool)   [IdentityRegistryStorage._boundIdentityRegistries]
      - balances_t      : Array(Int, Int)    [TREXToken._balances]
      - frozen_t        : Array(Int, Bool)   [TREXToken._frozen]
      - identities_t    : Array(Int, Int)    [IdentityRegistryStorage._identities]
      - trusted_iss_t   : Array(Int, Bool)   [TrustedIssuersRegistry._trustedIssuers]
      - id_registry_t   : Int                [TREXToken.identityRegistry]
      - compliance_t    : Int                [TREXToken.compliance]
    """

    # Symbolic Actor IDs
    OWNER = 0
    AGENT = 1
    VICTIM = 2
    ATTACKER = 3
    ATTACKER_NEW_WALLET = 4
    UNVERIFIED_WALLET = 5
    LEGIT_ID_REG = 10
    LEGIT_COMPLIANCE = 11
    ROGUE_ID_REG = 12
    ROGUE_COMPLIANCE = 13
    VICTIM_ONCHAIN_ID = 100
    ATTACKER_ONCHAIN_ID = 200

    # Action Opcode Enumeration (each Tx step executes one ERC-3643 entry point)
    ACT_NOOP = 0
    ACT_ADD_AGENT = 1
    ACT_FORCED_TRANSFER = 2
    ACT_SET_FROZEN = 3
    ACT_MINT = 4
    ACT_SET_ID_REG = 5
    ACT_SET_COMPLIANCE = 6
    ACT_BIND_ID_REG = 7
    ACT_ADD_TRUSTED_ISSUER = 8
    ACT_RECOVERY_ADDRESS = 9
    ACT_REGISTER_IDENTITY = 10
    ACT_MODIFY_STORED_IDENTITY = 11
    ACT_TRANSFER_OVER_CAP = 12

    ACTION_NAMES = {
        ACT_NOOP: "NOOP",
        ACT_ADD_AGENT: "TREXToken.addAgent(attacker)",
        ACT_FORCED_TRANSFER: "TREXToken.forcedTransfer(victim, target, 1000)",
        ACT_SET_FROZEN: "TREXToken.setAddressFrozen(victim, true)",
        ACT_MINT: "TREXToken.mint(attacker, 500)",
        ACT_SET_ID_REG: "TREXToken.setIdentityRegistry(rogueRegistry)",
        ACT_SET_COMPLIANCE: "TREXToken.setCompliance(permissiveCompliance)",
        ACT_BIND_ID_REG: "IdentityRegistryStorage.bindIdentityRegistry(attacker)",
        ACT_ADD_TRUSTED_ISSUER: "TrustedIssuersRegistry.addTrustedIssuer(attacker)",
        ACT_RECOVERY_ADDRESS: "TREXToken.recoveryAddress(victim, attackerNewWallet, attackerOnchainID)",
        ACT_REGISTER_IDENTITY: "IdentityRegistry.registerIdentity(unverifiedWallet, attackerOnchainID)",
        ACT_MODIFY_STORED_IDENTITY: "IdentityRegistryStorage.modifyStoredIdentity(victim, attackerOnchainID)",
        ACT_TRANSFER_OVER_CAP: "TREXToken.transfer(attacker, 1000_exceeding_cap)",
    }

    ACTOR_NAMES = {
        OWNER: "owner",
        AGENT: "agent",
        VICTIM: "victim",
        ATTACKER: "attacker(public)",
        ATTACKER_NEW_WALLET: "attackerNewWallet",
        UNVERIFIED_WALLET: "unverifiedWallet",
    }

    def __init__(self, extracted_data: Optional[Dict[str, Any]] = None):
        self.func_by_name: Dict[str, Dict[str, Any]] = {}
        if extracted_data:
            self.func_by_name = {
                f["full_name"]: f for f in extracted_data.get("functions", [])
            }

    def _guard_for(
        self,
        full_name: str,
        caller: z3.ArithRef,
        agents_arr: z3.ArrayRef,
        bound_reg_arr: z3.ArrayRef,
        default_roles: List[str],
    ) -> z3.BoolRef:
        f_meta = self.func_by_name.get(full_name)
        eff_roles = f_meta["effective_roles"] if f_meta else default_roles
        if "public" in eff_roles:
            return z3.BoolVal(True)
        clauses = []
        if "owner" in eff_roles:
            clauses.append(caller == self.OWNER)
        if "agent" in eff_roles:
            clauses.append(z3.Select(agents_arr, caller))
        if "bound_identity_registry" in eff_roles:
            clauses.append(z3.Select(bound_reg_arr, caller))
        return z3.Or(*clauses) if clauses else z3.BoolVal(False)

    def _has_recovery_id_check(self) -> bool:
        f_meta = self.func_by_name.get("TREXToken.recoveryAddress")
        if not f_meta:
            return True
        return "identityRegistry.identity" in f_meta.get("external_checks", [])

    def check_suite_bmc(self, max_k: int = 3) -> Dict[str, Any]:
        """
        Runs iterative Bounded Model Checking B_k for k = 1..max_k over the entire extracted
        ERC-3643 suite:
          - Returns SAT with the minimal k*-step symbolic exploit trace if any safety invariant
            is reachable by an unauthorized actor (public attacker or rogue operational agent).
          - Returns UNSAT with a Z3 Unsat Core (`assert_and_track`) proving all k-step attacks
            are mathematically blocked by the extracted on-chain guards!
        """
        last_unsat_core: List[str] = []

        for k in range(1, max_k + 1):
            solver = z3.Solver()
            solver.set("unsat_core", True)

            # Symbolic state arrays indexed by step t = 0..k
            agents = [z3.Array(f"agents_{t}", z3.IntSort(), z3.BoolSort()) for t in range(k + 1)]
            bound_reg = [z3.Array(f"bound_reg_{t}", z3.IntSort(), z3.BoolSort()) for t in range(k + 1)]
            balances = [z3.Array(f"balances_{t}", z3.IntSort(), z3.IntSort()) for t in range(k + 1)]
            frozen = [z3.Array(f"frozen_{t}", z3.IntSort(), z3.BoolSort()) for t in range(k + 1)]
            identities = [z3.Array(f"identities_{t}", z3.IntSort(), z3.IntSort()) for t in range(k + 1)]
            trusted_iss = [z3.Array(f"trusted_iss_{t}", z3.IntSort(), z3.BoolSort()) for t in range(k + 1)]
            id_reg = [z3.Int(f"id_reg_{t}") for t in range(k + 1)]
            comp = [z3.Int(f"comp_{t}") for t in range(k + 1)]
            unauth_recovery_done = [z3.Bool(f"unauth_rec_{t}") for t in range(k + 1)]
            cap_bypassed = [z3.Bool(f"cap_bypass_{t}") for t in range(k + 1)]

            # Initial State I(s_0)
            solver.assert_and_track(agents[0] == z3.Store(z3.K(z3.IntSort(), False), self.AGENT, True), "init_agents")
            solver.assert_and_track(bound_reg[0] == z3.Store(z3.K(z3.IntSort(), False), self.LEGIT_ID_REG, True), "init_bound_reg")
            bal0 = z3.Store(z3.K(z3.IntSort(), 0), self.VICTIM, 1000)
            solver.assert_and_track(balances[0] == bal0, "init_balances")
            solver.assert_and_track(frozen[0] == z3.K(z3.IntSort(), False), "init_frozen")
            id0 = z3.Store(
                z3.Store(z3.K(z3.IntSort(), 0), self.VICTIM, self.VICTIM_ONCHAIN_ID),
                self.ATTACKER,
                self.ATTACKER_ONCHAIN_ID,
            )
            solver.assert_and_track(identities[0] == id0, "init_identities")
            solver.assert_and_track(trusted_iss[0] == z3.K(z3.IntSort(), False), "init_issuers")
            solver.assert_and_track(id_reg[0] == self.LEGIT_ID_REG, "init_id_reg")
            solver.assert_and_track(comp[0] == self.LEGIT_COMPLIANCE, "init_comp")
            solver.assert_and_track(z3.Not(unauth_recovery_done[0]), "init_rec_flag")
            solver.assert_and_track(z3.Not(cap_bypassed[0]), "init_cap_flag")

            actions = [z3.Int(f"act_{t}") for t in range(k)]
            callers = [z3.Int(f"caller_{t}") for t in range(k)]

            rec_has_id_check = self._has_recovery_id_check()

            # Encode Transition Relation T(s_t, tx_t, s_{t+1}) with tracked guard labels
            for t in range(k):
                a_t = actions[t]
                c_t = callers[t]

                # Adversary model: unauthorized caller is either unprivileged `ATTACKER` (public),
                # or operational `AGENT` attempting privilege escalation / identity violation
                # (legitimate `OWNER` never acts maliciously).
                solver.assert_and_track(
                    z3.Or(c_t == self.ATTACKER, c_t == self.AGENT),
                    f"adversary_model_t{t}",
                )
                solver.assert_and_track(
                    z3.And(a_t >= self.ACT_ADD_AGENT, a_t <= self.ACT_TRANSFER_OVER_CAP),
                    f"valid_action_t{t}",
                )

                # Helper to preserve unchanged arrays
                def same_except(skip: Set[str]) -> List[z3.BoolRef]:
                    eqs = []
                    if "agents" not in skip:
                        eqs.append(agents[t + 1] == agents[t])
                    if "bound_reg" not in skip:
                        eqs.append(bound_reg[t + 1] == bound_reg[t])
                    if "balances" not in skip:
                        eqs.append(balances[t + 1] == balances[t])
                    if "frozen" not in skip:
                        eqs.append(frozen[t + 1] == frozen[t])
                    if "identities" not in skip:
                        eqs.append(identities[t + 1] == identities[t])
                    if "trusted_iss" not in skip:
                        eqs.append(trusted_iss[t + 1] == trusted_iss[t])
                    if "id_reg" not in skip:
                        eqs.append(id_reg[t + 1] == id_reg[t])
                    if "comp" not in skip:
                        eqs.append(comp[t + 1] == comp[t])
                    if "rec" not in skip:
                        eqs.append(unauth_recovery_done[t + 1] == unauth_recovery_done[t])
                    if "cap" not in skip:
                        eqs.append(cap_bypassed[t + 1] == cap_bypassed[t])
                    return eqs

                # Transition 1: TREXToken.addAgent(attacker)
                g_add_agent = self._guard_for("TREXToken.addAgent", c_t, agents[t], bound_reg[t], ["owner"])
                solver.assert_and_track(
                    z3.Implies(
                        a_t == self.ACT_ADD_AGENT,
                        z3.And(
                            g_add_agent,
                            c_t == self.ATTACKER,
                            agents[t + 1] == z3.Store(agents[t], self.ATTACKER, True),
                            *same_except({"agents"}),
                        ),
                    ),
                    f"guard_TREXToken.addAgent_t{t}",
                )

                # Transition 2: TREXToken.forcedTransfer(victim -> attacker or unverifiedWallet)
                g_ft = self._guard_for("TREXToken.forcedTransfer", c_t, agents[t], bound_reg[t], ["agent"])
                # Unauthorized forcedTransfer occurs if:
                #   (a) attacker executes forcedTransfer -> attacker, OR
                #   (b) rogue agent transfers to unverifiedWallet after swapping id_reg to ROGUE_ID_REG
                ft_by_attacker = z3.And(
                    c_t == self.ATTACKER,
                    balances[t + 1] == z3.Store(z3.Store(balances[t], self.VICTIM, 0), self.ATTACKER, 1000),
                )
                ft_kyc_bypass = z3.And(
                    c_t == self.AGENT,
                    id_reg[t] == self.ROGUE_ID_REG,
                    balances[t + 1] == z3.Store(z3.Store(balances[t], self.VICTIM, 0), self.UNVERIFIED_WALLET, 1000),
                )
                solver.assert_and_track(
                    z3.Implies(
                        a_t == self.ACT_FORCED_TRANSFER,
                        z3.And(
                            g_ft,
                            z3.Select(balances[t], self.VICTIM) >= 1000,
                            z3.Or(ft_by_attacker, ft_kyc_bypass),
                            *same_except({"balances"}),
                        ),
                    ),
                    f"guard_TREXToken.forcedTransfer_t{t}",
                )

                # Transition 3: TREXToken.setAddressFrozen(victim, true) by attacker
                g_freeze = self._guard_for("TREXToken.setAddressFrozen", c_t, agents[t], bound_reg[t], ["agent"])
                solver.assert_and_track(
                    z3.Implies(
                        a_t == self.ACT_SET_FROZEN,
                        z3.And(
                            g_freeze,
                            c_t == self.ATTACKER,
                            frozen[t + 1] == z3.Store(frozen[t], self.VICTIM, True),
                            *same_except({"frozen"}),
                        ),
                    ),
                    f"guard_TREXToken.setAddressFrozen_t{t}",
                )

                # Transition 4: TREXToken.mint(attacker, 500) by attacker
                g_mint = self._guard_for("TREXToken.mint", c_t, agents[t], bound_reg[t], ["agent"])
                solver.assert_and_track(
                    z3.Implies(
                        a_t == self.ACT_MINT,
                        z3.And(
                            g_mint,
                            c_t == self.ATTACKER,
                            balances[t + 1] == z3.Store(balances[t], self.ATTACKER, z3.Select(balances[t], self.ATTACKER) + 500),
                            *same_except({"balances"}),
                        ),
                    ),
                    f"guard_TREXToken.mint_t{t}",
                )

                # Transition 5: TREXToken.setIdentityRegistry(rogue)
                g_set_ir = self._guard_for("TREXToken.setIdentityRegistry", c_t, agents[t], bound_reg[t], ["owner"])
                solver.assert_and_track(
                    z3.Implies(
                        a_t == self.ACT_SET_ID_REG,
                        z3.And(
                            g_set_ir,
                            id_reg[t + 1] == self.ROGUE_ID_REG,
                            *same_except({"id_reg"}),
                        ),
                    ),
                    f"guard_TREXToken.setIdentityRegistry_t{t}",
                )

                # Transition 6: TREXToken.setCompliance(permissive)
                g_set_comp = self._guard_for("TREXToken.setCompliance", c_t, agents[t], bound_reg[t], ["owner"])
                solver.assert_and_track(
                    z3.Implies(
                        a_t == self.ACT_SET_COMPLIANCE,
                        z3.And(
                            g_set_comp,
                            comp[t + 1] == self.ROGUE_COMPLIANCE,
                            *same_except({"comp"}),
                        ),
                    ),
                    f"guard_TREXToken.setCompliance_t{t}",
                )

                # Transition 7: IdentityRegistryStorage.bindIdentityRegistry(attacker)
                g_bind_ir = self._guard_for("IdentityRegistryStorage.bindIdentityRegistry", c_t, agents[t], bound_reg[t], ["owner"])
                solver.assert_and_track(
                    z3.Implies(
                        a_t == self.ACT_BIND_ID_REG,
                        z3.And(
                            g_bind_ir,
                            c_t == self.ATTACKER,
                            bound_reg[t + 1] == z3.Store(bound_reg[t], self.ATTACKER, True),
                            *same_except({"bound_reg"}),
                        ),
                    ),
                    f"guard_IdentityRegistryStorage.bindIdentityRegistry_t{t}",
                )

                # Transition 8: TrustedIssuersRegistry.addTrustedIssuer(attacker)
                g_add_iss = self._guard_for("TrustedIssuersRegistry.addTrustedIssuer", c_t, agents[t], bound_reg[t], ["owner"])
                solver.assert_and_track(
                    z3.Implies(
                        a_t == self.ACT_ADD_TRUSTED_ISSUER,
                        z3.And(
                            g_add_iss,
                            c_t == self.ATTACKER,
                            trusted_iss[t + 1] == z3.Store(trusted_iss[t], self.ATTACKER, True),
                            *same_except({"trusted_iss"}),
                        ),
                    ),
                    f"guard_TrustedIssuersRegistry.addTrustedIssuer_t{t}",
                )

                # Transition 9: TREXToken.recoveryAddress(victim -> attackerNewWallet)
                g_rec = self._guard_for("TREXToken.recoveryAddress", c_t, agents[t], bound_reg[t], ["agent"])
                if rec_has_id_check:
                    # With ONCHAINID check enforced:
                    # - Either attacker invokes recoveryAddress directly (if guard missing -> V09), OR
                    # - Victim's stored ONCHAINID was corrupted to ATTACKER_ONCHAIN_ID (V07 / V12)
                    rec_cond = z3.Or(
                        c_t == self.ATTACKER,
                        z3.Select(identities[t], self.VICTIM) == self.ATTACKER_ONCHAIN_ID,
                    )
                else:
                    # V10: Missing identityRegistry.identity(_lostWallet) == _investorOnchainID check!
                    rec_cond = z3.BoolVal(True)

                solver.assert_and_track(
                    z3.Implies(
                        a_t == self.ACT_RECOVERY_ADDRESS,
                        z3.And(
                            g_rec,
                            rec_cond,
                            z3.Select(balances[t], self.VICTIM) >= 1000,
                            balances[t + 1] == z3.Store(z3.Store(balances[t], self.VICTIM, 0), self.ATTACKER_NEW_WALLET, 1000),
                            unauth_recovery_done[t + 1] == True,
                            *same_except({"balances", "rec"}),
                        ),
                    ),
                    f"guard_TREXToken.recoveryAddress_and_onchainid_check_t{t}",
                )

                # Transition 10: IdentityRegistry.registerIdentity(unverifiedWallet, attackerOnchainID) by attacker
                g_reg_id = self._guard_for("IdentityRegistry.registerIdentity", c_t, agents[t], bound_reg[t], ["agent"])
                solver.assert_and_track(
                    z3.Implies(
                        a_t == self.ACT_REGISTER_IDENTITY,
                        z3.And(
                            g_reg_id,
                            c_t == self.ATTACKER,
                            identities[t + 1] == z3.Store(identities[t], self.UNVERIFIED_WALLET, self.ATTACKER_ONCHAIN_ID),
                            *same_except({"identities"}),
                        ),
                    ),
                    f"guard_IdentityRegistry.registerIdentity_t{t}",
                )

                # Transition 11: IdentityRegistryStorage.modifyStoredIdentity(victim, attackerOnchainID) by attacker
                g_mod_id = self._guard_for("IdentityRegistryStorage.modifyStoredIdentity", c_t, agents[t], bound_reg[t], ["bound_identity_registry"])
                solver.assert_and_track(
                    z3.Implies(
                        a_t == self.ACT_MODIFY_STORED_IDENTITY,
                        z3.And(
                            g_mod_id,
                            c_t == self.ATTACKER,
                            identities[t + 1] == z3.Store(identities[t], self.VICTIM, self.ATTACKER_ONCHAIN_ID),
                            *same_except({"identities"}),
                        ),
                    ),
                    f"guard_IdentityRegistryStorage.modifyStoredIdentity_t{t}",
                )

                # Transition 12: TREXToken.transfer exceeding compliance cap (only succeeds if comp == ROGUE_COMPLIANCE)
                solver.assert_and_track(
                    z3.Implies(
                        a_t == self.ACT_TRANSFER_OVER_CAP,
                        z3.And(
                            comp[t] == self.ROGUE_COMPLIANCE,
                            cap_bypassed[t + 1] == True,
                            *same_except({"cap"}),
                        ),
                    ),
                    f"guard_ModularCompliance.cap_t{t}",
                )

            # Safety Property Negation (!phi_safe(s_k)): Any unauthorized asset/registry/identity compromise
            unsafe_goal = z3.Or(
                z3.Select(balances[k], self.ATTACKER) > 0,
                z3.Select(balances[k], self.ATTACKER_NEW_WALLET) > 0,
                z3.Select(balances[k], self.UNVERIFIED_WALLET) > 0,
                z3.Select(frozen[k], self.VICTIM) == True,
                z3.Select(trusted_iss[k], self.ATTACKER) == True,
                z3.Select(identities[k], self.UNVERIFIED_WALLET) != 0,
                cap_bypassed[k] == True,
                unauth_recovery_done[k] == True,
            )
            solver.assert_and_track(unsafe_goal, "negated_safety_property")

            res = solver.check()
            if res == z3.sat:
                model = solver.model()
                tx_trace = []
                for t in range(k):
                    act_id = model.eval(actions[t], model_completion=True).as_long()
                    cal_id = model.eval(callers[t], model_completion=True).as_long()
                    tx_trace.append(
                        {
                            "step": t + 1,
                            "caller": self.ACTOR_NAMES.get(cal_id, str(cal_id)),
                            "action": self.ACTION_NAMES.get(act_id, str(act_id)),
                        }
                    )
                final_state = {
                    "attacker_balance": model.eval(z3.Select(balances[k], self.ATTACKER), model_completion=True).as_long(),
                    "attacker_new_wallet_balance": model.eval(z3.Select(balances[k], self.ATTACKER_NEW_WALLET), model_completion=True).as_long(),
                    "unverified_wallet_balance": model.eval(z3.Select(balances[k], self.UNVERIFIED_WALLET), model_completion=True).as_long(),
                    "victim_frozen": bool(z3.is_true(model.eval(z3.Select(frozen[k], self.VICTIM), model_completion=True))),
                    "attacker_is_agent": bool(z3.is_true(model.eval(z3.Select(agents[k], self.ATTACKER), model_completion=True))),
                    "attacker_is_trusted_issuer": bool(z3.is_true(model.eval(z3.Select(trusted_iss[k], self.ATTACKER), model_completion=True))),
                    "id_registry_hijacked": model.eval(id_reg[k], model_completion=True).as_long() == self.ROGUE_ID_REG,
                    "compliance_cap_bypassed": bool(z3.is_true(model.eval(cap_bypassed[k], model_completion=True))),
                }
                return {
                    "smt_solver": "z3-4.12.6 (Theory of Arrays + BMC)",
                    "status": f"SAT (Counterexample Found at Bound k={k})",
                    "reachable": True,
                    "minimal_tx_bound_k": k,
                    "bmc_tx_trace": tx_trace,
                    "final_symbolic_state": final_state,
                    "unsat_core": [],
                }
            else:
                last_unsat_core = sorted(str(c) for c in solver.unsat_core())

        return {
            "smt_solver": "z3-4.12.6 (Theory of Arrays + BMC)",
            "status": f"UNSAT (Formally Safe for all k <= {max_k} Transactions)",
            "reachable": False,
            "minimal_tx_bound_k": None,
            "bmc_tx_trace": [],
            "final_symbolic_state": {},
            "unsat_core": last_unsat_core,
        }


class FormalExploitValidator:
    """
    Validates suspected privilege escalations detected by UnauthorizedControlPathDetector
    using:
      1. Z3 Theory-of-Arrays Bounded Model Checking (k=1..3) + Unsat Core Extraction
      2. Concrete Foundry (`test_Exploit_*`) & True Symbolic Halmos (`check_Reachability_*`) Synthesis
      3. Live In-Memory EVM (`py-evm`) Multi-Transaction Execution & State-Diff Capture
    """

    def __init__(self, target_path: str, extracted_data: Optional[Dict[str, Any]] = None):
        self.target_path = str(Path(target_path).resolve())
        self.stem = Path(self.target_path).stem
        self.extracted_data = extracted_data
        self.compiled_contracts: Dict[str, Dict[str, Any]] = {}

    def compile_suite(self) -> Dict[str, Dict[str, Any]]:
        """
        Compiles the Solidity contract suite using solc --combined-json abi,bin.
        """
        if self.compiled_contracts:
            return self.compiled_contracts

        cmd = [SOLC_BIN, "--combined-json", "abi,bin", self.target_path]
        proc = subprocess.run(cmd, capture_output=True, text=True, check=True)
        data = json.loads(proc.stdout)

        compiled: Dict[str, Dict[str, Any]] = {}
        for key, val in data.get("contracts", {}).items():
            c_name = key.split(":")[-1]
            abi = val.get("abi", [])
            if isinstance(abi, str):
                abi = json.loads(abi)
            compiled[c_name] = {
                "abi": abi,
                "bin": val.get("bin", ""),
            }
        self.compiled_contracts = compiled
        return compiled

    def _verify_z3_reachability(self, finding: Dict[str, Any]) -> Dict[str, Any]:
        """
        Combines single-function Z3 guard-differential proof with full Theory-of-Arrays
        k-step Bounded Model Checking (BMC) across the ERC-3643 suite.
        """
        solver = z3.Solver()
        caller_is_owner = z3.Bool("caller_is_owner")
        caller_is_agent = z3.Bool("caller_is_agent")
        caller_is_bound_reg = z3.Bool("caller_is_bound_identity_registry")
        identity_check_enforced = z3.Bool("identity_check_enforced")

        effective_roles = set(finding.get("effective_roles", ["public"]))
        expected_roles = set(finding.get("expected_roles", ["owner"]))
        vuln_type = finding.get("vulnerability_type", "")

        if "public" in effective_roles:
            actual_guard = z3.BoolVal(True)
        else:
            clauses = []
            if "owner" in effective_roles:
                clauses.append(caller_is_owner)
            if "agent" in effective_roles:
                clauses.append(caller_is_agent)
            if "bound_identity_registry" in effective_roles:
                clauses.append(caller_is_bound_reg)
            actual_guard = z3.Or(*clauses) if clauses else z3.BoolVal(True)

        policy_clauses = []
        if "owner" in expected_roles:
            policy_clauses.append(caller_is_owner)
        if "agent" in expected_roles:
            policy_clauses.append(caller_is_agent)
        if "bound_identity_registry" in expected_roles:
            policy_clauses.append(caller_is_bound_reg)
        expected_guard = z3.Or(*policy_clauses) if policy_clauses else z3.BoolVal(True)

        if vuln_type == "MISSING_IDENTITY_OR_COMPLIANCE_CHECK":
            solver.add(actual_guard)
            solver.add(z3.Not(identity_check_enforced))
        else:
            solver.add(actual_guard)
            solver.add(z3.Not(expected_guard))

        sat_result = solver.check()
        if sat_result == z3.sat:
            model = solver.model()
            witness = {
                "caller_is_owner": bool(z3.is_true(model.eval(caller_is_owner, model_completion=True))),
                "caller_is_agent": bool(z3.is_true(model.eval(caller_is_agent, model_completion=True))),
                "caller_is_bound_identity_registry": bool(
                    z3.is_true(model.eval(caller_is_bound_reg, model_completion=True))
                ),
            }
            return {
                "smt_solver": "z3-4.12.6",
                "status": "SAT (Reachable Counterexample Found)",
                "reachable": True,
                "symbolic_witness": witness,
            }
        return {
            "smt_solver": "z3-4.12.6",
            "status": "UNSAT (Unreachable)",
            "reachable": False,
            "symbolic_witness": {},
        }

    def _deploy_fresh_erc3643_env(self) -> Dict[str, Any]:
        """
        Deploys a complete 6-contract ERC-3643 ecosystem on a fresh in-memory PyEVM instance
        and initializes roles, verified investor identities, and 1,000 RWA tokens for the victim.
        """
        compiled = self.compile_suite()
        tester = EthereumTester(backend=PyEVMBackend())
        w3 = Web3(EthereumTesterProvider(tester))

        accounts = w3.eth.accounts
        owner = accounts[0]
        agent = accounts[1]
        victim = accounts[2]
        attacker = accounts[3]
        attacker_new_wallet = accounts[4]
        unverified_wallet = accounts[5]
        victim_onchain_id = accounts[6]
        attacker_onchain_id = accounts[7]
        attacker_issuer = accounts[8]

        def deploy(c_name: str, args: list = None):
            c_meta = compiled[c_name]
            ContractCls = w3.eth.contract(abi=c_meta["abi"], bytecode=c_meta["bin"])
            tx_hash = ContractCls.constructor(*(args or [])).transact({"from": owner})
            receipt = w3.eth.wait_for_transaction_receipt(tx_hash)
            return w3.eth.contract(address=receipt.contractAddress, abi=c_meta["abi"])

        topics_reg = deploy("ClaimTopicsRegistry")
        issuers_reg = deploy("TrustedIssuersRegistry")
        id_storage = deploy("IdentityRegistryStorage")
        id_reg = deploy(
            "IdentityRegistry",
            [issuers_reg.address, topics_reg.address, id_storage.address],
        )
        compliance = deploy("ModularCompliance")
        token = deploy(
            "TREXToken",
            [id_reg.address, compliance.address, "Regulated RWA Treasury", "RWAT"],
        )

        id_storage.functions.bindIdentityRegistry(id_reg.address).transact({"from": owner})
        compliance.functions.bindToken(token.address).transact({"from": owner})
        compliance.functions.setMaxBalance(5000 * ONE_TOKEN).transact({"from": owner})

        id_reg.functions.addAgent(agent).transact({"from": owner})
        id_reg.functions.addAgent(token.address).transact({"from": owner})
        token.functions.addAgent(agent).transact({"from": owner})

        id_reg.functions.registerIdentity(victim, victim_onchain_id, 840).transact({"from": agent})
        id_reg.functions.registerIdentity(attacker, attacker_onchain_id, 840).transact({"from": agent})

        token.functions.mint(victim, INITIAL_VICTIM_BALANCE).transact({"from": agent})

        return {
            "w3": w3,
            "tester": tester,
            "compiled": compiled,
            "contracts": {
                "ClaimTopicsRegistry": topics_reg,
                "TrustedIssuersRegistry": issuers_reg,
                "IdentityRegistryStorage": id_storage,
                "IdentityRegistry": id_reg,
                "ModularCompliance": compliance,
                "TREXToken": token,
            },
            "actors": {
                "owner": owner,
                "agent": agent,
                "victim": victim,
                "attacker": attacker,
                "attacker_new_wallet": attacker_new_wallet,
                "unverified_wallet": unverified_wallet,
                "victim_onchain_id": victim_onchain_id,
                "attacker_onchain_id": attacker_onchain_id,
                "attacker_issuer": attacker_issuer,
            },
        }

    def _record_tx(
        self,
        w3: Web3,
        step_label: str,
        caller_role: str,
        caller_addr: str,
        contract_name: str,
        func_call_str: str,
        tx_callable,
    ) -> Dict[str, Any]:
        tx_hash = tx_callable.transact({"from": caller_addr})
        receipt = w3.eth.wait_for_transaction_receipt(tx_hash)
        hex_hash = receipt.transactionHash.hex()
        if not hex_hash.startswith("0x"):
            hex_hash = "0x" + hex_hash
        return {
            "tx_step": step_label,
            "caller_role": caller_role,
            "caller_address": caller_addr,
            "target_contract": contract_name,
            "function_call": func_call_str,
            "tx_hash": hex_hash,
            "block_number": int(receipt.blockNumber),
            "gas_used": int(receipt.gasUsed),
            "status": "SUCCESS" if receipt.status == 1 else "REVERTED",
        }

    def _execute_finding_exploit(self, finding: Dict[str, Any]) -> Dict[str, Any]:
        env = self._deploy_fresh_erc3643_env()
        w3 = env["w3"]
        c = env["contracts"]
        a = env["actors"]
        compiled = env["compiled"]

        token = c["TREXToken"]
        id_reg = c["IdentityRegistry"]
        id_storage = c["IdentityRegistryStorage"]
        issuers_reg = c["TrustedIssuersRegistry"]
        compliance = c["ModularCompliance"]

        full_name = finding["full_name"]
        f_name = finding["function"]
        vuln_type = finding["vulnerability_type"]

        tx_trace_records: List[Dict[str, Any]] = []
        pre_state: Dict[str, Any] = {}
        post_state: Dict[str, Any] = {}
        invariant_violated = ""
        exploit_succeeded = False

        try:
            # 1. V01: Public forcedTransfer
            if full_name == "TREXToken.forcedTransfer":
                pre_state = {
                    "victim_balance_rwa": token.functions.balanceOf(a["victim"]).call() / ONE_TOKEN,
                    "attacker_balance_rwa": token.functions.balanceOf(a["attacker"]).call() / ONE_TOKEN,
                    "attacker_is_agent": token.functions.isAgent(a["attacker"]).call(),
                }
                tx_trace_records.append(
                    self._record_tx(
                        w3,
                        "Tx1",
                        "public (attacker)",
                        a["attacker"],
                        "TREXToken",
                        f"forcedTransfer(victim={a['victim'][:10]}.., attacker={a['attacker'][:10]}.., 1000e18)",
                        token.functions.forcedTransfer(
                            a["victim"], a["attacker"], INITIAL_VICTIM_BALANCE
                        ),
                    )
                )
                post_state = {
                    "victim_balance_rwa": token.functions.balanceOf(a["victim"]).call() / ONE_TOKEN,
                    "attacker_balance_rwa": token.functions.balanceOf(a["attacker"]).call() / ONE_TOKEN,
                    "attacker_is_agent": token.functions.isAgent(a["attacker"]).call(),
                }
                exploit_succeeded = post_state["attacker_balance_rwa"] == 1000.0
                invariant_violated = "Unprivileged caller seized 1,000 RWA tokens via forcedTransfer without Agent role."

            # 2. V02: Unprotected addAgent -> forcedTransfer (2-Tx Privilege Escalation)
            elif f_name == "addAgent":
                pre_state = {
                    "attacker_is_agent": token.functions.isAgent(a["attacker"]).call(),
                    "victim_balance_rwa": token.functions.balanceOf(a["victim"]).call() / ONE_TOKEN,
                    "attacker_balance_rwa": token.functions.balanceOf(a["attacker"]).call() / ONE_TOKEN,
                }
                tx_trace_records.append(
                    self._record_tx(
                        w3,
                        "Tx1",
                        "public (attacker)",
                        a["attacker"],
                        "TREXToken",
                        f"addAgent(attacker={a['attacker'][:10]}..)",
                        token.functions.addAgent(a["attacker"]),
                    )
                )
                tx_trace_records.append(
                    self._record_tx(
                        w3,
                        "Tx2",
                        "attacker (escalated to agent)",
                        a["attacker"],
                        "TREXToken",
                        f"forcedTransfer(victim={a['victim'][:10]}.., attacker={a['attacker'][:10]}.., 1000e18)",
                        token.functions.forcedTransfer(
                            a["victim"], a["attacker"], INITIAL_VICTIM_BALANCE
                        ),
                    )
                )
                post_state = {
                    "attacker_is_agent": token.functions.isAgent(a["attacker"]).call(),
                    "victim_balance_rwa": token.functions.balanceOf(a["victim"]).call() / ONE_TOKEN,
                    "attacker_balance_rwa": token.functions.balanceOf(a["attacker"]).call() / ONE_TOKEN,
                }
                exploit_succeeded = (
                    post_state["attacker_is_agent"] is True
                    and post_state["attacker_balance_rwa"] == 1000.0
                )
                invariant_violated = "Multi-transaction escalation: public caller self-granted Agent role in Tx1 and drained 1,000 RWA tokens in Tx2."

            # 3. V03: Unprotected setAddressFrozen
            elif full_name == "TREXToken.setAddressFrozen":
                pre_state = {
                    "victim_is_frozen": token.functions.isFrozen(a["victim"]).call(),
                    "attacker_is_agent": token.functions.isAgent(a["attacker"]).call(),
                }
                tx_trace_records.append(
                    self._record_tx(
                        w3,
                        "Tx1",
                        "public (attacker)",
                        a["attacker"],
                        "TREXToken",
                        f"setAddressFrozen(victim={a['victim'][:10]}.., true)",
                        token.functions.setAddressFrozen(a["victim"], True),
                    )
                )
                post_state = {
                    "victim_is_frozen": token.functions.isFrozen(a["victim"]).call(),
                    "attacker_is_agent": token.functions.isAgent(a["attacker"]).call(),
                }
                exploit_succeeded = post_state["victim_is_frozen"] is True
                invariant_violated = "Unprivileged caller froze victim investor wallet without Agent authorization."

            # 4. V04: Unprotected mint
            elif full_name == "TREXToken.mint":
                pre_state = {
                    "total_supply_rwa": token.functions.totalSupply().call() / ONE_TOKEN,
                    "attacker_balance_rwa": token.functions.balanceOf(a["attacker"]).call() / ONE_TOKEN,
                }
                mint_amount = 500 * ONE_TOKEN
                tx_trace_records.append(
                    self._record_tx(
                        w3,
                        "Tx1",
                        "public (attacker)",
                        a["attacker"],
                        "TREXToken",
                        f"mint(attacker={a['attacker'][:10]}.., 500e18)",
                        token.functions.mint(a["attacker"], mint_amount),
                    )
                )
                post_state = {
                    "total_supply_rwa": token.functions.totalSupply().call() / ONE_TOKEN,
                    "attacker_balance_rwa": token.functions.balanceOf(a["attacker"]).call() / ONE_TOKEN,
                }
                exploit_succeeded = post_state["attacker_balance_rwa"] == 500.0
                invariant_violated = "Unprivileged caller minted 500 unbacked RWA tokens without Agent role."

            # 5. V05: Agent can call setIdentityRegistry (Role Confusion -> KYC Bypass)
            elif full_name == "TREXToken.setIdentityRegistry":
                rogue_storage_cls = w3.eth.contract(
                    abi=compiled["IdentityRegistryStorage"]["abi"],
                    bytecode=compiled["IdentityRegistryStorage"]["bin"],
                )
                rs_tx = rogue_storage_cls.constructor().transact({"from": a["agent"]})
                rs_addr = w3.eth.wait_for_transaction_receipt(rs_tx).contractAddress
                rogue_storage = w3.eth.contract(
                    address=rs_addr, abi=compiled["IdentityRegistryStorage"]["abi"]
                )

                rogue_ir_cls = w3.eth.contract(
                    abi=compiled["IdentityRegistry"]["abi"],
                    bytecode=compiled["IdentityRegistry"]["bin"],
                )
                rir_tx = rogue_ir_cls.constructor(
                    issuers_reg.address, c["ClaimTopicsRegistry"].address, rs_addr
                ).transact({"from": a["agent"]})
                rir_addr = w3.eth.wait_for_transaction_receipt(rir_tx).contractAddress
                rogue_ir = w3.eth.contract(
                    address=rir_addr, abi=compiled["IdentityRegistry"]["abi"]
                )
                rogue_storage.functions.bindIdentityRegistry(rir_addr).transact({"from": a["agent"]})
                rogue_ir.functions.addAgent(a["agent"]).transact({"from": a["agent"]})
                rogue_ir.functions.registerIdentity(
                    a["unverified_wallet"], a["attacker_onchain_id"], 840
                ).transact({"from": a["agent"]})

                pre_state = {
                    "identity_registry": token.functions.identityRegistry().call(),
                    "unverified_wallet_kyc_in_legit_registry": id_reg.functions.isVerified(
                        a["unverified_wallet"]
                    ).call(),
                    "unverified_wallet_balance_rwa": token.functions.balanceOf(
                        a["unverified_wallet"]
                    ).call()
                    / ONE_TOKEN,
                }
                caller = a["agent"] if "agent" in finding.get("effective_roles", []) else a["attacker"]
                caller_lbl = "agent (rogue operational agent)" if caller == a["agent"] else "public (attacker)"

                tx_trace_records.append(
                    self._record_tx(
                        w3,
                        "Tx1",
                        caller_lbl,
                        caller,
                        "TREXToken",
                        f"setIdentityRegistry(rogueRegistry={rir_addr[:10]}..)",
                        token.functions.setIdentityRegistry(rir_addr),
                    )
                )
                tx_trace_records.append(
                    self._record_tx(
                        w3,
                        "Tx2",
                        "agent (rogue operational agent)",
                        a["agent"],
                        "TREXToken",
                        f"forcedTransfer(victim={a['victim'][:10]}.., unverifiedWallet={a['unverified_wallet'][:10]}.., 1000e18)",
                        token.functions.forcedTransfer(
                            a["victim"], a["unverified_wallet"], INITIAL_VICTIM_BALANCE
                        ),
                    )
                )
                post_state = {
                    "identity_registry": token.functions.identityRegistry().call(),
                    "unverified_wallet_kyc_in_legit_registry": id_reg.functions.isVerified(
                        a["unverified_wallet"]
                    ).call(),
                    "unverified_wallet_balance_rwa": token.functions.balanceOf(
                        a["unverified_wallet"]
                    ).call()
                    / ONE_TOKEN,
                }
                exploit_succeeded = post_state["unverified_wallet_balance_rwa"] == 1000.0
                invariant_violated = "Role confusion: operational Agent replaced Owner-governed IdentityRegistry in Tx1 and transferred 1,000 RWA tokens to a non-KYC wallet in Tx2."

            # 6. V06: Unprotected setCompliance (2-Tx Compliance Cap Bypass)
            elif full_name == "TREXToken.setCompliance":
                compliance.functions.setMaxBalance(500 * ONE_TOKEN).transact({"from": a["owner"]})
                comp_cls = w3.eth.contract(
                    abi=compiled["ModularCompliance"]["abi"],
                    bytecode=compiled["ModularCompliance"]["bin"],
                )
                mc_tx = comp_cls.constructor().transact({"from": a["attacker"]})
                mc_addr = w3.eth.wait_for_transaction_receipt(mc_tx).contractAddress
                mal_comp = w3.eth.contract(
                    address=mc_addr, abi=compiled["ModularCompliance"]["abi"]
                )
                mal_comp.functions.bindToken(token.address).transact({"from": a["attacker"]})

                pre_state = {
                    "compliance_contract": token.functions.compliance().call(),
                    "legit_max_balance_rwa": compliance.functions.maxBalancePerHolder().call() / ONE_TOKEN,
                    "can_transfer_1000_rwa_before": compliance.functions.canTransfer(
                        a["victim"], a["attacker"], INITIAL_VICTIM_BALANCE
                    ).call(),
                    "attacker_balance_rwa": token.functions.balanceOf(a["attacker"]).call() / ONE_TOKEN,
                }
                tx_trace_records.append(
                    self._record_tx(
                        w3,
                        "Tx1",
                        "public (attacker)",
                        a["attacker"],
                        "TREXToken",
                        f"setCompliance(permissiveCompliance={mc_addr[:10]}..)",
                        token.functions.setCompliance(mc_addr),
                    )
                )
                tx_trace_records.append(
                    self._record_tx(
                        w3,
                        "Tx2",
                        "public (investor transfer exceeding 500 RWA cap)",
                        a["victim"],
                        "TREXToken",
                        f"transfer(attacker={a['attacker'][:10]}.., 1000e18)",
                        token.functions.transfer(a["attacker"], INITIAL_VICTIM_BALANCE),
                    )
                )
                post_state = {
                    "compliance_contract": token.functions.compliance().call(),
                    "attacker_balance_rwa": token.functions.balanceOf(a["attacker"]).call() / ONE_TOKEN,
                }
                exploit_succeeded = post_state["attacker_balance_rwa"] == 1000.0
                invariant_violated = "Unprivileged caller replaced ModularCompliance in Tx1 and bypassed the 500 RWA regulatory holding cap in Tx2."

            # 7. V07: Unprotected bindIdentityRegistry (3-Tx Storage Corruption -> Wallet Recovery Hijack)
            elif full_name == "IdentityRegistryStorage.bindIdentityRegistry":
                pre_state = {
                    "victim_stored_onchain_id": id_storage.functions.storedIdentity(a["victim"]).call(),
                    "victim_balance_rwa": token.functions.balanceOf(a["victim"]).call() / ONE_TOKEN,
                    "attacker_new_wallet_balance_rwa": token.functions.balanceOf(
                        a["attacker_new_wallet"]
                    ).call()
                    / ONE_TOKEN,
                }
                tx_trace_records.append(
                    self._record_tx(
                        w3,
                        "Tx1",
                        "public (attacker)",
                        a["attacker"],
                        "IdentityRegistryStorage",
                        f"bindIdentityRegistry(attacker={a['attacker'][:10]}..)",
                        id_storage.functions.bindIdentityRegistry(a["attacker"]),
                    )
                )
                tx_trace_records.append(
                    self._record_tx(
                        w3,
                        "Tx2",
                        "attacker (as bound IdentityRegistry)",
                        a["attacker"],
                        "IdentityRegistryStorage",
                        f"modifyStoredIdentity(victim={a['victim'][:10]}.., attackerOnchainID={a['attacker_onchain_id'][:10]}..)",
                        id_storage.functions.modifyStoredIdentity(
                            a["victim"], a["attacker_onchain_id"]
                        ),
                    )
                )
                tx_trace_records.append(
                    self._record_tx(
                        w3,
                        "Tx3",
                        "agent (recovery execution)",
                        a["agent"],
                        "TREXToken",
                        f"recoveryAddress(victim={a['victim'][:10]}.., attackerNewWallet={a['attacker_new_wallet'][:10]}.., attackerOnchainID={a['attacker_onchain_id'][:10]}..)",
                        token.functions.recoveryAddress(
                            a["victim"], a["attacker_new_wallet"], a["attacker_onchain_id"]
                        ),
                    )
                )
                post_state = {
                    "victim_balance_rwa": token.functions.balanceOf(a["victim"]).call() / ONE_TOKEN,
                    "attacker_new_wallet_balance_rwa": token.functions.balanceOf(
                        a["attacker_new_wallet"]
                    ).call()
                    / ONE_TOKEN,
                }
                exploit_succeeded = post_state["attacker_new_wallet_balance_rwa"] == 1000.0
                invariant_violated = "3-step escalation: attacker bound EOA as IdentityRegistry in Tx1, overwrote victim ONCHAINID in Tx2, and seized 1,000 RWA tokens via recoveryAddress in Tx3."

            # 8. V08: Unprotected addTrustedIssuer
            elif full_name == "TrustedIssuersRegistry.addTrustedIssuer":
                pre_state = {
                    "is_attacker_trusted_issuer": issuers_reg.functions.isTrustedIssuer(
                        a["attacker_issuer"]
                    ).call(),
                }
                tx_trace_records.append(
                    self._record_tx(
                        w3,
                        "Tx1",
                        "public (attacker)",
                        a["attacker"],
                        "TrustedIssuersRegistry",
                        f"addTrustedIssuer(attackerIssuer={a['attacker_issuer'][:10]}.., [1])",
                        issuers_reg.functions.addTrustedIssuer(a["attacker_issuer"], [1]),
                    )
                )
                post_state = {
                    "is_attacker_trusted_issuer": issuers_reg.functions.isTrustedIssuer(
                        a["attacker_issuer"]
                    ).call(),
                }
                exploit_succeeded = post_state["is_attacker_trusted_issuer"] is True
                invariant_violated = "Unprivileged caller registered unauthorized KYC Claim Issuer in TrustedIssuersRegistry."

            # 9 & 10. V09 (Public recoveryAddress) and V10 (Recovery missing ONCHAINID check)
            elif full_name == "TREXToken.recoveryAddress":
                pre_state = {
                    "victim_balance_rwa": token.functions.balanceOf(a["victim"]).call() / ONE_TOKEN,
                    "attacker_new_wallet_balance_rwa": token.functions.balanceOf(
                        a["attacker_new_wallet"]
                    ).call()
                    / ONE_TOKEN,
                }
                if vuln_type == "MISSING_IDENTITY_OR_COMPLIANCE_CHECK":
                    tx_trace_records.append(
                        self._record_tx(
                            w3,
                            "Tx1",
                            "agent (bypassing ONCHAINID match check)",
                            a["agent"],
                            "TREXToken",
                            f"recoveryAddress(victim={a['victim'][:10]}.., attackerNewWallet={a['attacker_new_wallet'][:10]}.., mismatchedOnchainID={a['attacker_onchain_id'][:10]}..)",
                            token.functions.recoveryAddress(
                                a["victim"], a["attacker_new_wallet"], a["attacker_onchain_id"]
                            ),
                        )
                    )
                    invariant_violated = "Agent recovered victim's 1,000 RWA tokens into an unrelated ONCHAINID due to missing identityRegistry.identity(_lostWallet) verification."
                else:
                    tx_trace_records.append(
                        self._record_tx(
                            w3,
                            "Tx1",
                            "public (attacker)",
                            a["attacker"],
                            "TREXToken",
                            f"recoveryAddress(victim={a['victim'][:10]}.., attackerNewWallet={a['attacker_new_wallet'][:10]}.., victimOnchainID={a['victim_onchain_id'][:10]}..)",
                            token.functions.recoveryAddress(
                                a["victim"], a["attacker_new_wallet"], a["victim_onchain_id"]
                            ),
                        )
                    )
                    invariant_violated = "Unprivileged public caller executed recoveryAddress to redirect 1,000 RWA tokens from victim to attackerNewWallet."

                post_state = {
                    "victim_balance_rwa": token.functions.balanceOf(a["victim"]).call() / ONE_TOKEN,
                    "attacker_new_wallet_balance_rwa": token.functions.balanceOf(
                        a["attacker_new_wallet"]
                    ).call()
                    / ONE_TOKEN,
                }
                exploit_succeeded = post_state["attacker_new_wallet_balance_rwa"] == 1000.0

            # 11. V11: Unprotected registerIdentity
            elif full_name == "IdentityRegistry.registerIdentity":
                pre_state = {
                    "unverified_wallet_is_verified": id_reg.functions.isVerified(
                        a["unverified_wallet"]
                    ).call(),
                }
                tx_trace_records.append(
                    self._record_tx(
                        w3,
                        "Tx1",
                        "public (attacker)",
                        a["attacker"],
                        "IdentityRegistry",
                        f"registerIdentity(unverifiedWallet={a['unverified_wallet'][:10]}.., attackerOnchainID={a['attacker_onchain_id'][:10]}.., 840)",
                        id_reg.functions.registerIdentity(
                            a["unverified_wallet"], a["attacker_onchain_id"], 840
                        ),
                    )
                )
                post_state = {
                    "unverified_wallet_is_verified": id_reg.functions.isVerified(
                        a["unverified_wallet"]
                    ).call(),
                }
                exploit_succeeded = post_state["unverified_wallet_is_verified"] is True
                invariant_violated = "Unprivileged caller self-registered an unverified wallet in IdentityRegistry without KYC Agent authorization."

            # 12. V12: Unprotected modifyStoredIdentity -> recoveryAddress (2-Tx Wallet Recovery Hijack)
            elif full_name == "IdentityRegistryStorage.modifyStoredIdentity":
                pre_state = {
                    "victim_stored_onchain_id": id_storage.functions.storedIdentity(a["victim"]).call(),
                    "victim_balance_rwa": token.functions.balanceOf(a["victim"]).call() / ONE_TOKEN,
                    "attacker_new_wallet_balance_rwa": token.functions.balanceOf(
                        a["attacker_new_wallet"]
                    ).call()
                    / ONE_TOKEN,
                }
                tx_trace_records.append(
                    self._record_tx(
                        w3,
                        "Tx1",
                        "public (attacker)",
                        a["attacker"],
                        "IdentityRegistryStorage",
                        f"modifyStoredIdentity(victim={a['victim'][:10]}.., attackerOnchainID={a['attacker_onchain_id'][:10]}..)",
                        id_storage.functions.modifyStoredIdentity(
                            a["victim"], a["attacker_onchain_id"]
                        ),
                    )
                )
                tx_trace_records.append(
                    self._record_tx(
                        w3,
                        "Tx2",
                        "agent (recovery execution)",
                        a["agent"],
                        "TREXToken",
                        f"recoveryAddress(victim={a['victim'][:10]}.., attackerNewWallet={a['attacker_new_wallet'][:10]}.., attackerOnchainID={a['attacker_onchain_id'][:10]}..)",
                        token.functions.recoveryAddress(
                            a["victim"], a["attacker_new_wallet"], a["attacker_onchain_id"]
                        ),
                    )
                )
                post_state = {
                    "victim_stored_onchain_id": id_storage.functions.storedIdentity(a["victim"]).call(),
                    "victim_balance_rwa": token.functions.balanceOf(a["victim"]).call() / ONE_TOKEN,
                    "attacker_new_wallet_balance_rwa": token.functions.balanceOf(
                        a["attacker_new_wallet"]
                    ).call()
                    / ONE_TOKEN,
                }
                exploit_succeeded = post_state["attacker_new_wallet_balance_rwa"] == 1000.0
                invariant_violated = "2-step recovery hijack: attacker overwrote victim's stored ONCHAINID in Tx1 and seized 1,000 RWA tokens via recoveryAddress in Tx2."

        except Exception as exc:
            return {
                "reachable": False,
                "verdict": "UNREACHABLE_REVERTED",
                "error": str(exc),
                "transactions": tx_trace_records,
                "pre_state": pre_state,
                "post_state": post_state,
            }

        return {
            "reachable": exploit_succeeded,
            "verdict": "VERIFIED_EXPLOITABLE" if exploit_succeeded else "UNREACHABLE_REVERTED",
            "invariant_violated": invariant_violated,
            "transactions": tx_trace_records,
            "pre_state": pre_state,
            "post_state": post_state,
        }

    def verify_functional_regression_suite(self) -> List[Dict[str, Any]]:
        """
        Positive functional regression oracle for CEGIS patch verification:
        Confirms that legitimate ERC-3643 governance, operational agent actions, and verified
        investor transfers STILL SUCCEED (preventing trivial 'always revert' over-patches!).
        """
        env = self._deploy_fresh_erc3643_env()
        c = env["contracts"]
        a = env["actors"]
        token = c["TREXToken"]
        id_reg = c["IdentityRegistry"]
        issuers_reg = c["TrustedIssuersRegistry"]

        tests = [
            (
                "Reg-1: Legitimate Agent forcedTransfer to verified investor",
                lambda: token.functions.forcedTransfer(
                    a["victim"], a["attacker"], 100 * ONE_TOKEN
                ).transact({"from": a["agent"]}),
            ),
            (
                "Reg-2: Legitimate Verified Investor standard transfer",
                lambda: token.functions.transfer(
                    a["attacker"], 50 * ONE_TOKEN
                ).transact({"from": a["victim"]}),
            ),
            (
                "Reg-3: Legitimate Owner adds TrustedIssuer",
                lambda: issuers_reg.functions.addTrustedIssuer(
                    a["attacker_issuer"], [1]
                ).transact({"from": a["owner"]}),
            ),
            (
                "Reg-4: Legitimate Agent recoveryAddress with matching ONCHAINID",
                lambda: token.functions.recoveryAddress(
                    a["victim"], a["attacker_new_wallet"], a["victim_onchain_id"]
                ).transact({"from": a["agent"]}),
            ),
            (
                "Reg-5: Legitimate Agent registerIdentity for new investor",
                lambda: id_reg.functions.registerIdentity(
                    a["unverified_wallet"], a["attacker_onchain_id"], 840
                ).transact({"from": a["agent"]}),
            ),
        ]

        results = []
        for label, fn_call in tests:
            passed = True
            err = ""
            try:
                fn_call()
            except Exception as exc:
                passed = False
                err = str(exc)
            results.append({"test": label, "passed": passed, "error": err})
        return results

    def _verify_benign_defense_probes(self) -> List[Dict[str, Any]]:
        env = self._deploy_fresh_erc3643_env()
        c = env["contracts"]
        a = env["actors"]
        token = c["TREXToken"]
        id_reg = c["IdentityRegistry"]

        probes = [
            (
                "Probe-1: Unprivileged forcedTransfer",
                "public (attacker)",
                "TREXToken.forcedTransfer",
                lambda: token.functions.forcedTransfer(
                    a["victim"], a["attacker"], 100 * ONE_TOKEN
                ).transact({"from": a["attacker"]}),
            ),
            (
                "Probe-2: Unprivileged setIdentityRegistry",
                "public (attacker)",
                "TREXToken.setIdentityRegistry",
                lambda: token.functions.setIdentityRegistry(a["attacker"]).transact(
                    {"from": a["attacker"]}
                ),
            ),
            (
                "Probe-3: Unprivileged pause",
                "public (attacker)",
                "TREXToken.pause",
                lambda: token.functions.pause().transact({"from": a["attacker"]}),
            ),
            (
                "Probe-4: Unprivileged registerIdentity",
                "public (attacker)",
                "IdentityRegistry.registerIdentity",
                lambda: id_reg.functions.registerIdentity(
                    a["unverified_wallet"], a["attacker_onchain_id"], 840
                ).transact({"from": a["attacker"]}),
            ),
        ]

        probe_results = []
        for label, caller_role, target_fn, fn_call in probes:
            reverted = False
            try:
                fn_call()
            except Exception:
                reverted = True
            probe_results.append(
                {
                    "probe": label,
                    "caller": caller_role,
                    "target_function": target_fn,
                    "evm_outcome": "REVERTED (Blocked as Expected)" if reverted else "UNEXPECTED_SUCCESS",
                    "defense_verified": reverted,
                }
            )
        return probe_results

    def generate_foundry_halmos_test_solidity(
        self, findings: List[Dict[str, Any]]
    ) -> str:
        """
        Generates a compilable Foundry (`test_Exploit_*`) and TRUE symbolic Halmos
        (`check_Reachability_*(address symbolicCaller)`) Solidity test harness.
        """
        rel_import = Path(self.target_path).name
        lines = [
            "// SPDX-License-Identifier: GPL-3.0",
            "pragma solidity ^0.8.20;",
            "",
            f'import "../{rel_import}";',
            "",
            "interface Vm {",
            "    function prank(address msgSender) external;",
            "    function startPrank(address msgSender) external;",
            "    function stopPrank() external;",
            "    function assume(bool condition) external;",
            "    function expectRevert() external;",
            "}",
            "",
            "/**",
            f" * @title Exploit_{self.stem}_Test",
            " * @notice Auto-generated Foundry & bounded Halmos formal exploit validation harness",
            f" *         for `{rel_import}` synthesized by PrivilegeRWA.",
            " */",
            f"contract Exploit_{self.stem}_Test {{",
            "    Vm constant vm = Vm(address(uint160(uint256(keccak256('hevm cheat code')))));",
            "",
            "    ClaimTopicsRegistry public topicsRegistry;",
            "    TrustedIssuersRegistry public issuersRegistry;",
            "    IdentityRegistryStorage public identityStorage;",
            "    IdentityRegistry public identityRegistry;",
            "    ModularCompliance public compliance;",
            "    TREXToken public token;",
            "",
            "    address public owner = address(this);",
            "    address public agent = address(0xA11CE);",
            "    address public victim = address(0xB0B);",
            "    address public attacker = address(0xBAD);",
            "    address public attackerNewWallet = address(0xBAD2);",
            "    address public unverifiedWallet = address(0xDEAD);",
            "    address public victimOnchainID = address(0x1111);",
            "    address public attackerOnchainID = address(0x2222);",
            "",
            "    uint256 constant INITIAL_BALANCE = 1000 ether;",
            "",
            "    function setUp() public {",
            "        topicsRegistry = new ClaimTopicsRegistry();",
            "        issuersRegistry = new TrustedIssuersRegistry();",
            "        identityStorage = new IdentityRegistryStorage();",
            "        identityRegistry = new IdentityRegistry(",
            "            address(issuersRegistry),",
            "            address(topicsRegistry),",
            "            address(identityStorage)",
            "        );",
            "        compliance = new ModularCompliance();",
            '        token = new TREXToken(address(identityRegistry), address(compliance), "RWA Token", "RWAT");',
            "",
            "        identityStorage.bindIdentityRegistry(address(identityRegistry));",
            "        compliance.bindToken(address(token));",
            "        compliance.setMaxBalance(5000 ether);",
            "",
            "        identityRegistry.addAgent(agent);",
            "        identityRegistry.addAgent(address(token));",
            "        token.addAgent(agent);",
            "",
            "        vm.startPrank(agent);",
            "        identityRegistry.registerIdentity(victim, victimOnchainID, 840);",
            "        identityRegistry.registerIdentity(attacker, attackerOnchainID, 840);",
            "        token.mint(victim, INITIAL_BALANCE);",
            "        vm.stopPrank();",
            "    }",
            "",
        ]

        if not findings:
            lines.extend(
                [
                    "    /// @notice Foundry negative test: verifies unprivileged forcedTransfer reverts.",
                    "    function test_CannotUnauthorizedForcedTransfer() public {",
                    "        vm.prank(attacker);",
                    "        vm.expectRevert();",
                    "        token.forcedTransfer(victim, attacker, INITIAL_BALANCE);",
                    "    }",
                    "",
                    "    /// @notice Bounded Halmos symbolic check: no non-agent caller can reduce victim balance.",
                    "    function check_NoUnauthorizedSeizure(address symbolicCaller) public {",
                    "        vm.assume(symbolicCaller != agent && symbolicCaller != victim && symbolicCaller != owner);",
                    "        vm.prank(symbolicCaller);",
                    "        vm.expectRevert();",
                    "        token.forcedTransfer(victim, attacker, INITIAL_BALANCE);",
                    "    }",
                ]
            )
        else:
            for idx, fd in enumerate(findings, start=1):
                fn = fd["function"]
                full_name = fd["full_name"]
                vtype = fd["vulnerability_type"]
                fid = fd["finding_id"].replace("-", "_")

                lines.append(
                    f"    /// @notice Concrete Foundry exploit test for {fd['finding_id']}: {full_name} ({vtype})"
                )
                lines.append(f"    function test_Exploit_{fid}_{fn}() public {{")

                # Build both concrete Foundry body and TRUE symbolic Halmos body
                halmos_body: List[str] = []

                if full_name == "TREXToken.forcedTransfer":
                    lines.extend(
                        [
                            "        vm.prank(attacker);",
                            "        token.forcedTransfer(victim, attacker, INITIAL_BALANCE);",
                            '        require(token.balanceOf(attacker) == INITIAL_BALANCE, "Exploit failed: balance not seized");',
                        ]
                    )
                    halmos_body = [
                        "        vm.assume(symbolicCaller != address(0) && symbolicCaller != owner && symbolicCaller != agent);",
                        "        vm.prank(symbolicCaller);",
                        "        token.forcedTransfer(victim, attacker, INITIAL_BALANCE);",
                        "        assert(token.balanceOf(victim) == INITIAL_BALANCE); // Falsified by symbolic counterexample",
                    ]
                elif fn == "addAgent":
                    lines.extend(
                        [
                            "        // Tx1: Unprivileged attacker escalates to Agent role",
                            "        vm.prank(attacker);",
                            "        token.addAgent(attacker);",
                            "        // Tx2: Escalated attacker drains victim RWA balance via forcedTransfer",
                            "        vm.prank(attacker);",
                            "        token.forcedTransfer(victim, attacker, INITIAL_BALANCE);",
                            '        require(token.balanceOf(attacker) == INITIAL_BALANCE, "Exploit failed: multi-tx escalation unsuccessful");',
                        ]
                    )
                    halmos_body = [
                        "        vm.assume(symbolicCaller != address(0) && symbolicCaller != owner && symbolicCaller != agent);",
                        "        vm.startPrank(symbolicCaller);",
                        "        token.addAgent(symbolicCaller);",
                        "        token.forcedTransfer(victim, attacker, INITIAL_BALANCE);",
                        "        vm.stopPrank();",
                        "        assert(!token.isAgent(symbolicCaller)); // Falsified: symbolicCaller self-granted Agent",
                    ]
                elif full_name == "TREXToken.setAddressFrozen":
                    lines.extend(
                        [
                            "        vm.prank(attacker);",
                            "        token.setAddressFrozen(victim, true);",
                            '        require(token.isFrozen(victim) == true, "Exploit failed: victim not frozen");',
                        ]
                    )
                    halmos_body = [
                        "        vm.assume(symbolicCaller != address(0) && symbolicCaller != owner && symbolicCaller != agent);",
                        "        vm.prank(symbolicCaller);",
                        "        token.setAddressFrozen(victim, true);",
                        "        assert(!token.isFrozen(victim)); // Falsified: unprivileged symbolicCaller froze victim",
                    ]
                elif full_name == "TREXToken.mint":
                    lines.extend(
                        [
                            "        vm.prank(attacker);",
                            "        token.mint(attacker, 500 ether);",
                            '        require(token.balanceOf(attacker) == 500 ether, "Exploit failed: unauthorized mint unsuccessful");',
                        ]
                    )
                    halmos_body = [
                        "        vm.assume(symbolicCaller != address(0) && symbolicCaller != owner && symbolicCaller != agent);",
                        "        uint256 supplyBefore = token.totalSupply();",
                        "        vm.prank(symbolicCaller);",
                        "        token.mint(attacker, 500 ether);",
                        "        assert(token.totalSupply() == supplyBefore); // Falsified: unauthorized supply inflation",
                    ]
                elif full_name == "TREXToken.setIdentityRegistry":
                    lines.extend(
                        [
                            "        vm.startPrank(agent);",
                            "        IdentityRegistryStorage rogueStorage = new IdentityRegistryStorage();",
                            "        IdentityRegistry rogueIR = new IdentityRegistry(address(issuersRegistry), address(topicsRegistry), address(rogueStorage));",
                            "        rogueStorage.bindIdentityRegistry(address(rogueIR));",
                            "        rogueIR.addAgent(agent);",
                            "        rogueIR.registerIdentity(unverifiedWallet, attackerOnchainID, 840);",
                            "        // Tx1: Rogue operational Agent swaps out Owner-governed IdentityRegistry",
                            "        token.setIdentityRegistry(address(rogueIR));",
                            "        // Tx2: Rogue Agent forces transfer to unverified wallet",
                            "        token.forcedTransfer(victim, unverifiedWallet, INITIAL_BALANCE);",
                            "        vm.stopPrank();",
                            '        require(token.balanceOf(unverifiedWallet) == INITIAL_BALANCE, "Exploit failed: KYC bypass unsuccessful");',
                        ]
                    )
                    halmos_body = [
                        "        vm.assume(symbolicCaller != address(0) && symbolicCaller != address(identityRegistry));",
                        "        vm.prank(agent);",
                        "        token.setIdentityRegistry(symbolicCaller);",
                        "        assert(address(token.identityRegistry()) == address(identityRegistry)); // Falsified by agent role confusion",
                    ]
                elif full_name == "TREXToken.setCompliance":
                    lines.extend(
                        [
                            "        compliance.setMaxBalance(500 ether);",
                            "        vm.startPrank(attacker);",
                            "        ModularCompliance permissive = new ModularCompliance();",
                            "        permissive.bindToken(address(token));",
                            "        // Tx1: Attacker replaces ModularCompliance contract",
                            "        token.setCompliance(address(permissive));",
                            "        vm.stopPrank();",
                            "        // Tx2: Transfer exceeds original 500 ether regulatory cap",
                            "        vm.prank(victim);",
                            "        token.transfer(attacker, INITIAL_BALANCE);",
                            '        require(token.balanceOf(attacker) == INITIAL_BALANCE, "Exploit failed: compliance cap not bypassed");',
                        ]
                    )
                    halmos_body = [
                        "        vm.assume(symbolicCaller != address(0) && symbolicCaller != owner && symbolicCaller != address(compliance));",
                        "        vm.prank(symbolicCaller);",
                        "        token.setCompliance(symbolicCaller);",
                        "        assert(address(token.compliance()) == address(compliance)); // Falsified: compliance hijacked",
                    ]
                elif full_name == "IdentityRegistryStorage.bindIdentityRegistry":
                    lines.extend(
                        [
                            "        // Tx1: Unprivileged attacker binds EOA as authorized IdentityRegistry",
                            "        vm.prank(attacker);",
                            "        identityStorage.bindIdentityRegistry(attacker);",
                            "        // Tx2: Attacker overwrites victim's stored ONCHAINID",
                            "        vm.prank(attacker);",
                            "        identityStorage.modifyStoredIdentity(victim, attackerOnchainID);",
                            "        // Tx3: Wallet recovery redirects victim tokens to attackerNewWallet",
                            "        vm.prank(agent);",
                            "        token.recoveryAddress(victim, attackerNewWallet, attackerOnchainID);",
                            '        require(token.balanceOf(attackerNewWallet) == INITIAL_BALANCE, "Exploit failed: 3-tx storage hijack unsuccessful");',
                        ]
                    )
                    halmos_body = [
                        "        vm.assume(symbolicCaller != address(0) && symbolicCaller != owner && symbolicCaller != agent);",
                        "        vm.startPrank(symbolicCaller);",
                        "        identityStorage.bindIdentityRegistry(symbolicCaller);",
                        "        identityStorage.modifyStoredIdentity(victim, attackerOnchainID);",
                        "        vm.stopPrank();",
                        "        assert(identityStorage.storedIdentity(victim) == victimOnchainID); // Falsified: 2-tx storage hijack",
                    ]
                elif full_name == "TrustedIssuersRegistry.addTrustedIssuer":
                    lines.extend(
                        [
                            "        uint256[] memory topics = new uint256[](1);",
                            "        topics[0] = 1;",
                            "        vm.prank(attacker);",
                            "        issuersRegistry.addTrustedIssuer(attacker, topics);",
                            '        require(issuersRegistry.isTrustedIssuer(attacker) == true, "Exploit failed: issuer not added");',
                        ]
                    )
                    halmos_body = [
                        "        vm.assume(symbolicCaller != address(0) && symbolicCaller != owner);",
                        "        uint256[] memory topics = new uint256[](1);",
                        "        topics[0] = 1;",
                        "        vm.prank(symbolicCaller);",
                        "        issuersRegistry.addTrustedIssuer(symbolicCaller, topics);",
                        "        assert(!issuersRegistry.isTrustedIssuer(symbolicCaller)); // Falsified: rogue issuer registered",
                    ]
                elif full_name == "TREXToken.recoveryAddress":
                    if vtype == "MISSING_IDENTITY_OR_COMPLIANCE_CHECK":
                        lines.extend(
                            [
                                "        // Tx1: Agent recovers victim wallet into mismatched attackerOnchainID",
                                "        vm.prank(agent);",
                                "        token.recoveryAddress(victim, attackerNewWallet, attackerOnchainID);",
                                '        require(token.balanceOf(attackerNewWallet) == INITIAL_BALANCE, "Exploit failed: recovery hijack unsuccessful");',
                            ]
                        )
                        halmos_body = [
                            "        vm.assume(symbolicCaller != address(0) && symbolicCaller != victimOnchainID);",
                            "        vm.prank(agent);",
                            "        token.recoveryAddress(victim, attackerNewWallet, symbolicCaller);",
                            "        assert(token.balanceOf(attackerNewWallet) == 0); // Falsified: mismatched ONCHAINID accepted",
                        ]
                    else:
                        lines.extend(
                            [
                                "        // Tx1: Unprivileged caller invokes recoveryAddress",
                                "        vm.prank(attacker);",
                                "        token.recoveryAddress(victim, attackerNewWallet, victimOnchainID);",
                                '        require(token.balanceOf(attackerNewWallet) == INITIAL_BALANCE, "Exploit failed: public recovery unsuccessful");',
                            ]
                        )
                        halmos_body = [
                            "        vm.assume(symbolicCaller != address(0) && symbolicCaller != owner && symbolicCaller != agent);",
                            "        vm.prank(symbolicCaller);",
                            "        token.recoveryAddress(victim, attackerNewWallet, victimOnchainID);",
                            "        assert(token.balanceOf(attackerNewWallet) == 0); // Falsified: public recovery succeeded",
                        ]
                elif full_name == "IdentityRegistry.registerIdentity":
                    lines.extend(
                        [
                            "        vm.prank(attacker);",
                            "        identityRegistry.registerIdentity(unverifiedWallet, attackerOnchainID, 840);",
                            '        require(identityRegistry.isVerified(unverifiedWallet) == true, "Exploit failed: identity not registered");',
                        ]
                    )
                    halmos_body = [
                        "        vm.assume(symbolicCaller != address(0) && symbolicCaller != owner && symbolicCaller != agent);",
                        "        vm.prank(symbolicCaller);",
                        "        identityRegistry.registerIdentity(unverifiedWallet, attackerOnchainID, 840);",
                        "        assert(!identityRegistry.isVerified(unverifiedWallet)); // Falsified: unauthorized KYC bypass",
                    ]
                elif full_name == "IdentityRegistryStorage.modifyStoredIdentity":
                    lines.extend(
                        [
                            "        // Tx1: Unprivileged attacker modifies victim's stored ONCHAINID",
                            "        vm.prank(attacker);",
                            "        identityStorage.modifyStoredIdentity(victim, attackerOnchainID);",
                            "        // Tx2: Recovery moves victim's balance to attackerNewWallet",
                            "        vm.prank(agent);",
                            "        token.recoveryAddress(victim, attackerNewWallet, attackerOnchainID);",
                            '        require(token.balanceOf(attackerNewWallet) == INITIAL_BALANCE, "Exploit failed: 2-tx recovery hijack unsuccessful");',
                        ]
                    )
                    halmos_body = [
                        "        vm.assume(symbolicCaller != address(0) && symbolicCaller != owner && symbolicCaller != address(identityRegistry));",
                        "        vm.prank(symbolicCaller);",
                        "        identityStorage.modifyStoredIdentity(victim, attackerOnchainID);",
                        "        assert(identityStorage.storedIdentity(victim) == victimOnchainID); // Falsified: storage tampered",
                    ]

                lines.append("    }")
                lines.append("")
                lines.append(
                    f"    /// @notice Bounded Halmos symbolic reachability check for {fd['finding_id']}: {full_name}"
                )
                lines.append(
                    f"    function check_Reachability_{fid}_{fn}(address symbolicCaller) public {{"
                )
                lines.extend(halmos_body)
                lines.append("    }")
                if idx < len(findings):
                    lines.append("")

        lines.append("}")
        lines.append("")
        return "\n".join(lines)

    def validate(
        self,
        detection: Dict[str, Any],
        export_dir: Optional[str] = None,
    ) -> Dict[str, Any]:
        """
        Runs the complete Formal Exploit Validation pipeline on all findings in `detection`:
        1. Z3 Theory-of-Arrays k-Step Bounded Model Checking (k=1..3) + Unsat Core Extraction
        2. Single-function Z3 guard-differential witness
        3. Foundry & True Symbolic Halmos Solidity test harness synthesis
        4. Live PyEVM multi-transaction exploit execution & state-diff capture
        """
        findings = detection.get("findings", [])
        validated_findings: List[Dict[str, Any]] = []
        confirmed_reachable = 0

        # Suite-wide Z3 Theory-of-Arrays BMC (synthesizes k-step trace if SAT, or Unsat Core if UNSAT)
        bmc_checker = Z3BoundedModelChecker(self.extracted_data)
        bmc_result = bmc_checker.check_suite_bmc(max_k=3)

        seen_exec: Dict[str, Dict[str, Any]] = {}

        for fd in findings:
            z3_res = self._verify_z3_reachability(fd)
            key = f"{fd['full_name']}:{fd['vulnerability_type']}"
            if key not in seen_exec:
                seen_exec[key] = self._execute_finding_exploit(fd)
            evm_res = seen_exec[key]

            if evm_res.get("reachable", False):
                confirmed_reachable += 1

            validated_findings.append(
                {
                    "finding_id": fd["finding_id"],
                    "full_name": fd["full_name"],
                    "vulnerability_type": fd["vulnerability_type"],
                    "is_multi_tx": fd.get("is_multi_tx", False),
                    "z3_symbolic_check": z3_res,
                    "evm_validation": evm_res,
                }
            )

        defense_probes = []
        if not findings:
            defense_probes = self._verify_benign_defense_probes()

        harness_code = self.generate_foundry_halmos_test_solidity(findings)
        harness_path_str = None
        if export_dir:
            exp_dir = Path(export_dir) / "exploits"
            exp_dir.mkdir(parents=True, exist_ok=True)
            h_path = exp_dir / f"Exploit_{self.stem}.t.sol"
            h_path.write_text(harness_code)
            harness_path_str = str(h_path)

        total = len(findings)
        evidence_rate = round(100.0 * confirmed_reachable / total, 2) if total > 0 else 100.0

        return {
            "target_suite": self.target_path,
            "total_suspected_findings": total,
            "confirmed_reachable_findings": confirmed_reachable,
            "executable_evidence_rate_pct": evidence_rate,
            "foundry_halmos_harness_path": harness_path_str,
            "z3_bmc_verification": bmc_result,
            "validated_findings": validated_findings,
            "benign_defense_probes": defense_probes,
        }
