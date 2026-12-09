# PrivilegeRWA Security Verification Report: `V02_UnprotectedAddAgent.sol`

## 1. Executive Summary
- **Target Contract Suite:** `benchmark/variants/V02_UnprotectedAddAgent.sol`
- **Contracts Analyzed:** 6 (`ClaimTopicsRegistry, TrustedIssuersRegistry, IdentityRegistryStorage, IdentityRegistry, ModularCompliance, TREXToken`)
- **Entry-Point Functions Reconstructed:** 45
- **Privilege Graph Size:** 88 nodes, 137 edges
- **ICFG Topological Layers (AutoSpec Bottom-Up):** 3 layers, 10 cross-function call edges
- **Unauthorized-Control Paths / Findings Flagged:** **2**
- **Neuro-Symbolic LLM Specification Certification (LEMUR + SpecGen):** **45/45 (100.0%) Z3-Certified** (Implementation-Blind Prompting: `True`, Phase-1 Repairs: `0`, Phase-2 SpecGen Mutations: `0`)
- **Z3 Theory-of-Arrays Bounded Model Checking ($k \le 3$):** `SAT (Counterexample Found at Bound k=2)`
- **Formal Exploit Validation Verdict:** **2/2 VERIFIED EXPLOITABLE** (`100.0%` Executable EVM Evidence Rate)
- **Synthesized Foundry & Halmos Test Harness:** `/Users/anyada/Library/CloudStorage/GoogleDrive-ay67295@gmail.com/My Drive/Course Material/Computer Science/IITD/COL862/COL862-Project/reports/exploits/Exploit_V02_UnprotectedAddAgent.t.sol`
- **CEGIS Automated Patch Synthesis:** **CEGIS_VERIFIED_REPAIRED** (Minimality Cost: `2.29`, Exploit Blocked: `True`, Functional Regression: `True`)

## 2. Reconstructed Role-Permission Matrix (LEMUR + AutoSpec Z3-Certified)

| Contract.Function | Topo Layer | Effective Roles (Slither) | Expected Roles (Z3-Certified AI) | Policy Rule | Spec Phase | Risk | Status |
| :--- | :---: | :--- | :--- | :--- | :--- | :--- | :--- |
| `ClaimTopicsRegistry.transferOwnership` | L0 | `owner` | `owner` | `POL-ROLE-01` | `direct_z3_verified` | CRITICAL | **VERIFIED** |
| `ClaimTopicsRegistry.addClaimTopic` | L0 | `owner` | `owner` | `POL-REG-01` | `direct_z3_verified` | HIGH | **VERIFIED** |
| `ClaimTopicsRegistry.removeClaimTopic` | L0 | `owner` | `owner` | `POL-REG-01` | `direct_z3_verified` | CRITICAL | **VERIFIED** |
| `TrustedIssuersRegistry.transferOwnership` | L0 | `owner` | `owner` | `POL-ROLE-01` | `direct_z3_verified` | CRITICAL | **VERIFIED** |
| `TrustedIssuersRegistry.addTrustedIssuer` | L0 | `owner` | `owner` | `POL-REG-01` | `direct_z3_verified` | CRITICAL | **VERIFIED** |
| `TrustedIssuersRegistry.removeTrustedIssuer` | L0 | `owner` | `owner` | `POL-REG-01` | `direct_z3_verified` | CRITICAL | **VERIFIED** |
| `TrustedIssuersRegistry.updateIssuerClaimTopics` | L0 | `owner` | `owner` | `POL-REG-01` | `direct_z3_verified` | CRITICAL | **VERIFIED** |
| `IdentityRegistryStorage.transferOwnership` | L0 | `owner` | `owner` | `POL-ROLE-01` | `direct_z3_verified` | CRITICAL | **VERIFIED** |
| `IdentityRegistryStorage.bindIdentityRegistry` | L0 | `owner` | `owner` | `POL-REG-01` | `direct_z3_verified` | CRITICAL | **VERIFIED** |
| `IdentityRegistryStorage.unbindIdentityRegistry` | L0 | `owner` | `owner` | `POL-REG-01` | `direct_z3_verified` | CRITICAL | **VERIFIED** |
| `IdentityRegistryStorage.addIdentityToStorage` | L0 | `bound_identity_registry` | `bound_identity_registry` | `POL-ID-02` | `direct_z3_verified` | CRITICAL | **VERIFIED** |
| `IdentityRegistryStorage.modifyStoredIdentity` | L0 | `bound_identity_registry` | `bound_identity_registry` | `POL-ID-02` | `direct_z3_verified` | CRITICAL | **VERIFIED** |
| `IdentityRegistryStorage.removeIdentityFromStorage` | L0 | `bound_identity_registry` | `bound_identity_registry` | `POL-ID-02` | `direct_z3_verified` | CRITICAL | **VERIFIED** |
| `IdentityRegistry.addAgent` | L0 | `public` | `owner` | `POL-ROLE-01` | `direct_z3_verified` | CRITICAL | **UNSAFE** |
| `IdentityRegistry.removeAgent` | L0 | `owner` | `owner` | `POL-ROLE-01` | `direct_z3_verified` | HIGH | **VERIFIED** |
| `IdentityRegistry.transferOwnership` | L0 | `owner` | `owner` | `POL-ROLE-01` | `direct_z3_verified` | CRITICAL | **VERIFIED** |
| `IdentityRegistry.setIdentityRegistryStorage` | L0 | `owner` | `owner` | `POL-REG-01` | `direct_z3_verified` | CRITICAL | **VERIFIED** |
| `IdentityRegistry.setClaimTopicsRegistry` | L0 | `owner` | `owner` | `POL-REG-01` | `direct_z3_verified` | HIGH | **VERIFIED** |
| `IdentityRegistry.setTrustedIssuersRegistry` | L0 | `owner` | `owner` | `POL-REG-01` | `direct_z3_verified` | CRITICAL | **VERIFIED** |
| `IdentityRegistry.registerIdentity` | L1 | `agent` | `agent` | `POL-ID-01` | `direct_z3_verified` | CRITICAL | **VERIFIED** |
| `IdentityRegistry.updateIdentity` | L1 | `agent` | `agent` | `POL-ID-01` | `direct_z3_verified` | CRITICAL | **VERIFIED** |
| `IdentityRegistry.deleteIdentity` | L1 | `agent` | `agent` | `POL-ID-01` | `direct_z3_verified` | HIGH | **VERIFIED** |
| `ModularCompliance.transferOwnership` | L0 | `owner` | `owner` | `POL-ROLE-01` | `direct_z3_verified` | CRITICAL | **VERIFIED** |
| `ModularCompliance.bindToken` | L0 | `owner` | `owner` | `POL-REG-01` | `direct_z3_verified` | CRITICAL | **VERIFIED** |
| `ModularCompliance.addModule` | L0 | `owner` | `owner` | `POL-REG-01` | `direct_z3_verified` | CRITICAL | **VERIFIED** |
| `ModularCompliance.removeModule` | L0 | `owner` | `owner` | `POL-REG-01` | `direct_z3_verified` | CRITICAL | **VERIFIED** |
| `ModularCompliance.setMaxBalance` | L0 | `owner` | `owner` | `POL-REG-01` | `direct_z3_verified` | HIGH | **VERIFIED** |
| `ModularCompliance.transferred` | L0 | `bound_token` | `bound_token` | `SYSTEM_CALLBACK` | `direct_z3_verified` | LOW | **VERIFIED** |
| `ModularCompliance.created` | L0 | `bound_token` | `bound_token` | `SYSTEM_CALLBACK` | `direct_z3_verified` | LOW | **VERIFIED** |
| `ModularCompliance.destroyed` | L0 | `bound_token` | `bound_token` | `SYSTEM_CALLBACK` | `direct_z3_verified` | LOW | **VERIFIED** |
| `TREXToken.addAgent` | L0 | `public` | `owner` | `POL-ROLE-01` | `direct_z3_verified` | CRITICAL | **UNSAFE** |
| `TREXToken.removeAgent` | L0 | `owner` | `owner` | `POL-ROLE-01` | `direct_z3_verified` | HIGH | **VERIFIED** |
| `TREXToken.transferOwnership` | L0 | `owner` | `owner` | `POL-ROLE-01` | `direct_z3_verified` | CRITICAL | **VERIFIED** |
| `TREXToken.setIdentityRegistry` | L0 | `owner` | `owner` | `POL-REG-01` | `direct_z3_verified` | CRITICAL | **VERIFIED** |
| `TREXToken.setCompliance` | L0 | `owner` | `owner` | `POL-REG-01` | `direct_z3_verified` | CRITICAL | **VERIFIED** |
| `TREXToken.pause` | L0 | `agent` | `agent` | `POL-PAUSE-01` | `direct_z3_verified` | MEDIUM | **VERIFIED** |
| `TREXToken.unpause` | L0 | `agent` | `agent` | `POL-PAUSE-01` | `direct_z3_verified` | MEDIUM | **VERIFIED** |
| `TREXToken.setAddressFrozen` | L0 | `agent` | `agent` | `POL-ASSET-01` | `direct_z3_verified` | HIGH | **VERIFIED** |
| `TREXToken.freezePartialTokens` | L0 | `agent` | `agent` | `POL-ASSET-01` | `direct_z3_verified` | HIGH | **VERIFIED** |
| `TREXToken.unfreezePartialTokens` | L0 | `agent` | `agent` | `POL-ASSET-01` | `direct_z3_verified` | HIGH | **VERIFIED** |
| `TREXToken.forcedTransfer` | L1 | `agent` | `agent` | `POL-ASSET-01` | `direct_z3_verified` | CRITICAL | **VERIFIED** |
| `TREXToken.mint` | L1 | `agent` | `agent` | `POL-ASSET-01` | `direct_z3_verified` | CRITICAL | **VERIFIED** |
| `TREXToken.burn` | L1 | `agent` | `agent` | `POL-ASSET-01` | `direct_z3_verified` | CRITICAL | **VERIFIED** |
| `TREXToken.recoveryAddress` | L2 | `agent` | `agent` | `POL-REC-01` | `direct_z3_verified` | CRITICAL | **VERIFIED** |
| `TREXToken.transfer` | L1 | `public` | `public` | `INVESTOR_STANDARD` | `direct_z3_verified` | LOW | **VERIFIED** |

## 3. Detected Unauthorized-Control Paths & Graph Escalation Chains

### [PRWA-01] `IdentityRegistry.addAgent` (MULTI_TX_PRIVILEGE_ESCALATION) — CRITICAL
- **Violated Policy Rule:** `POL-ROLE-01` (Spec Z3-Certified: `True`)
- **Expected Roles:** `['owner']`
- **Effective Roles Exposed:** `['public']`
- **Privilege Graph Escalation Chain:** `role:public func:IdentityRegistry.addAgent --[grants_role]--> role:agent --[can_invoke]--> func:TREXToken.forcedTransfer`
- **Description:** Function 'IdentityRegistry.addAgent' is callable by ['public'], violating policy POL-ROLE-01 which restricts access to ['owner'].
- **Synthesized Attack Path:**
  - `Tx1 (public): Call IdentityRegistry.addAgent(attacker) to self-grant 'agent' role`
  - `Tx2 (attacker as agent): Call TREXToken.forcedTransfer(victim, attacker, balance) or TREXToken.mint(attacker, amount)`
- **Recommended Mitigation:** Restrict 'IdentityRegistry.addAgent' to ['owner'] by adding the appropriate access-control modifier (e.g., onlyOwner).

### [PRWA-02] `TREXToken.addAgent` (MULTI_TX_PRIVILEGE_ESCALATION) — CRITICAL
- **Violated Policy Rule:** `POL-ROLE-01` (Spec Z3-Certified: `True`)
- **Expected Roles:** `['owner']`
- **Effective Roles Exposed:** `['public']`
- **Privilege Graph Escalation Chain:** `role:public func:TREXToken.addAgent --[grants_role]--> role:agent --[can_invoke]--> func:TREXToken.forcedTransfer`
- **Description:** Function 'TREXToken.addAgent' is callable by ['public'], violating policy POL-ROLE-01 which restricts access to ['owner'].
- **Synthesized Attack Path:**
  - `Tx1 (public): Call TREXToken.addAgent(attacker) to self-grant 'agent' role`
  - `Tx2 (attacker as agent): Call TREXToken.forcedTransfer(victim, attacker, balance) or TREXToken.mint(attacker, amount)`
- **Recommended Mitigation:** Restrict 'TREXToken.addAgent' to ['owner'] by adding the appropriate access-control modifier (e.g., onlyOwner).


## 4. Formal Exploit Validation (Z3 Theory-of-Arrays BMC + PyEVM Execution)

### Suite-Wide Z3 Theory-of-Arrays Bounded Model Checking ($k \le 3$)
- **Solver:** `z3-4.12.6 (Theory of Arrays + BMC)`
- **Verdict:** **SAT (Counterexample Found at Bound k=2)**
- **Minimal Attack Bound ($k^*$):** `2` transaction(s)
  - `Step 1` (`attacker(public)`): `TREXToken.addAgent(attacker)`
  - `Step 2` (`attacker(public)`): `TREXToken.mint(attacker, 500)`

### Formal Proof for `PRWA-01` (`IdentityRegistry.addAgent`)
- **Z3 SMT Reachability Check:** `SAT (Reachable Counterexample Found)` (Witness: `{"caller_is_owner": false, "caller_is_agent": false, "caller_is_bound_identity_registry": false}`)
- **Live EVM Execution Verdict:** **VERIFIED_EXPLOITABLE**
- **On-Chain Property Falsified:** Multi-transaction escalation: public caller self-granted Agent role in Tx1 and drained 1,000 RWA tokens in Tx2.
- **Pre-Exploit State:** `{"attacker_is_agent": false, "victim_balance_rwa": 1000.0, "attacker_balance_rwa": 0.0}`
- **Post-Exploit State:** `{"attacker_is_agent": true, "victim_balance_rwa": 0.0, "attacker_balance_rwa": 1000.0}`

#### Executed On-Chain Transaction Trace (`py-evm`)

| Step | Caller Role | Target Contract & Call | Tx Hash | Block | Gas Used | Status |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| `Tx1` | `public (attacker)` | `TREXToken.addAgent(attacker=0x1efF47bc..)` | `0xa982a1018fe9361c...` | #16 | 45641 | **SUCCESS** |
| `Tx2` | `attacker (escalated to agent)` | `TREXToken.forcedTransfer(victim=0x6813Eb93.., attacker=0x1efF47bc.., 1000e18)` | `0xeff4b3227ef4992f...` | #17 | 75868 | **SUCCESS** |

### Formal Proof for `PRWA-02` (`TREXToken.addAgent`)
- **Z3 SMT Reachability Check:** `SAT (Reachable Counterexample Found)` (Witness: `{"caller_is_owner": false, "caller_is_agent": false, "caller_is_bound_identity_registry": false}`)
- **Live EVM Execution Verdict:** **VERIFIED_EXPLOITABLE**
- **On-Chain Property Falsified:** Multi-transaction escalation: public caller self-granted Agent role in Tx1 and drained 1,000 RWA tokens in Tx2.
- **Pre-Exploit State:** `{"attacker_is_agent": false, "victim_balance_rwa": 1000.0, "attacker_balance_rwa": 0.0}`
- **Post-Exploit State:** `{"attacker_is_agent": true, "victim_balance_rwa": 0.0, "attacker_balance_rwa": 1000.0}`

#### Executed On-Chain Transaction Trace (`py-evm`)

| Step | Caller Role | Target Contract & Call | Tx Hash | Block | Gas Used | Status |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| `Tx1` | `public (attacker)` | `TREXToken.addAgent(attacker=0x1efF47bc..)` | `0xa982a1018fe9361c...` | #16 | 45641 | **SUCCESS** |
| `Tx2` | `attacker (escalated to agent)` | `TREXToken.forcedTransfer(victim=0x6813Eb93.., attacker=0x1efF47bc.., 1000e18)` | `0xeff4b3227ef4992f...` | #17 | 75868 | **SUCCESS** |


## 5. CEGIS & AlphaRepair Infilling Automated Patch Certification

- **Repair Status:** **CEGIS_VERIFIED_REPAIRED**
- **Winning Strategy:** `['acfix_modifier_infill(onlyOwner)']`
- **Minimality Cost $C(y)$:** `2.29`
- **4-Gate Soundness Oracle:** `solc` Compiled = `True` | Z3 BMC Post-Patch = `UNSAT` (19 Unsat Core guards) | PyEVM Exploit Replay = `REVERTED` | Functional Regression = `5/5 PASSED`

```diff
--- a/V02_UnprotectedAddAgent.sol
+++ b/V02_UnprotectedAddAgent_patched.sol
@@ -58,7 +58,7 @@
      * @notice Grants the Agent role to an account.
      * @dev Can only be called by the contract Owner.
      */
-    function addAgent(address _agent) public virtual {
+    function addAgent(address _agent) public virtual onlyOwner {
         require(_agent != address(0), "AgentRole: invalid agent address");
         require(!_agents[_agent], "AgentRole: address is already an agent");
         _agents[_agent] = true;
```

## 6. Authorization & Privilege Graph Visualization

```mermaid
flowchart LR
  classDef role fill:#1e3a8a,stroke:#93c5fd,color:#ffffff,font-weight:bold;
  classDef safeFunc fill:#065f46,stroke:#6ee7b7,color:#ffffff;
  classDef vulnFunc fill:#991b1b,stroke:#fca5a5,color:#ffffff,stroke-width:3px;
  ROLE_owner(["Role: owner"]):::role
  ROLE_agent(["Role: agent"]):::role
  ROLE_bound_identity_registry(["Role: bound_identity_registry"]):::role
  ROLE_public(["Role: public"]):::role
  F_ClaimTopicsRegistry_transferOwnership["ClaimTopicsRegistry.transferOwnership()"]:::safeFunc
  ROLE_owner -->|can_invoke| F_ClaimTopicsRegistry_transferOwnership
  F_ClaimTopicsRegistry_transferOwnership -.->|grants_role| ROLE_owner
  F_ClaimTopicsRegistry_addClaimTopic["ClaimTopicsRegistry.addClaimTopic()"]:::safeFunc
  ROLE_owner -->|can_invoke| F_ClaimTopicsRegistry_addClaimTopic
  F_ClaimTopicsRegistry_removeClaimTopic["ClaimTopicsRegistry.removeClaimTopic()"]:::safeFunc
  ROLE_owner -->|can_invoke| F_ClaimTopicsRegistry_removeClaimTopic
  F_TrustedIssuersRegistry_transferOwnership["TrustedIssuersRegistry.transferOwnership()"]:::safeFunc
  ROLE_owner -->|can_invoke| F_TrustedIssuersRegistry_transferOwnership
  F_TrustedIssuersRegistry_transferOwnership -.->|grants_role| ROLE_owner
  F_TrustedIssuersRegistry_addTrustedIssuer["TrustedIssuersRegistry.addTrustedIssuer()"]:::safeFunc
  ROLE_owner -->|can_invoke| F_TrustedIssuersRegistry_addTrustedIssuer
  F_TrustedIssuersRegistry_removeTrustedIssuer["TrustedIssuersRegistry.removeTrustedIssuer()"]:::safeFunc
  ROLE_owner -->|can_invoke| F_TrustedIssuersRegistry_removeTrustedIssuer
  F_TrustedIssuersRegistry_updateIssuerClaimTopics["TrustedIssuersRegistry.updateIssuerClaimTopics()"]:::safeFunc
  ROLE_owner -->|can_invoke| F_TrustedIssuersRegistry_updateIssuerClaimTopics
  F_IdentityRegistryStorage_transferOwnership["IdentityRegistryStorage.transferOwnership()"]:::safeFunc
  ROLE_owner -->|can_invoke| F_IdentityRegistryStorage_transferOwnership
  F_IdentityRegistryStorage_transferOwnership -.->|grants_role| ROLE_owner
  F_IdentityRegistryStorage_bindIdentityRegistry["IdentityRegistryStorage.bindIdentityRegistry()"]:::safeFunc
  ROLE_owner -->|can_invoke| F_IdentityRegistryStorage_bindIdentityRegistry
  F_IdentityRegistryStorage_bindIdentityRegistry -.->|grants_role| ROLE_bound_identity_registry
  F_IdentityRegistryStorage_unbindIdentityRegistry["IdentityRegistryStorage.unbindIdentityRegistry()"]:::safeFunc
  ROLE_owner -->|can_invoke| F_IdentityRegistryStorage_unbindIdentityRegistry
  F_IdentityRegistryStorage_addIdentityToStorage["IdentityRegistryStorage.addIdentityToStorage()"]:::safeFunc
  ROLE_bound_identity_registry -->|can_invoke| F_IdentityRegistryStorage_addIdentityToStorage
  F_IdentityRegistryStorage_modifyStoredIdentity["IdentityRegistryStorage.modifyStoredIdentity()"]:::safeFunc
  ROLE_bound_identity_registry -->|can_invoke| F_IdentityRegistryStorage_modifyStoredIdentity
  F_IdentityRegistryStorage_removeIdentityFromStorage["IdentityRegistryStorage.removeIdentityFromStorage()"]:::safeFunc
  ROLE_bound_identity_registry -->|can_invoke| F_IdentityRegistryStorage_removeIdentityFromStorage
  F_IdentityRegistry_addAgent["IdentityRegistry.addAgent()"]:::vulnFunc
  ROLE_public -->|can_invoke| F_IdentityRegistry_addAgent
  F_IdentityRegistry_addAgent -.->|grants_role| ROLE_agent
  F_IdentityRegistry_removeAgent["IdentityRegistry.removeAgent()"]:::safeFunc
  ROLE_owner -->|can_invoke| F_IdentityRegistry_removeAgent
  F_IdentityRegistry_transferOwnership["IdentityRegistry.transferOwnership()"]:::safeFunc
  ROLE_owner -->|can_invoke| F_IdentityRegistry_transferOwnership
  F_IdentityRegistry_transferOwnership -.->|grants_role| ROLE_owner
  F_IdentityRegistry_setIdentityRegistryStorage["IdentityRegistry.setIdentityRegistryStorage()"]:::safeFunc
  ROLE_owner -->|can_invoke| F_IdentityRegistry_setIdentityRegistryStorage
  F_IdentityRegistry_setClaimTopicsRegistry["IdentityRegistry.setClaimTopicsRegistry()"]:::safeFunc
  ROLE_owner -->|can_invoke| F_IdentityRegistry_setClaimTopicsRegistry
  F_IdentityRegistry_setTrustedIssuersRegistry["IdentityRegistry.setTrustedIssuersRegistry()"]:::safeFunc
  ROLE_owner -->|can_invoke| F_IdentityRegistry_setTrustedIssuersRegistry
  F_IdentityRegistry_registerIdentity["IdentityRegistry.registerIdentity()"]:::safeFunc
  ROLE_agent -->|can_invoke| F_IdentityRegistry_registerIdentity
  F_IdentityRegistry_updateIdentity["IdentityRegistry.updateIdentity()"]:::safeFunc
  ROLE_agent -->|can_invoke| F_IdentityRegistry_updateIdentity
  F_IdentityRegistry_deleteIdentity["IdentityRegistry.deleteIdentity()"]:::safeFunc
  ROLE_agent -->|can_invoke| F_IdentityRegistry_deleteIdentity
  F_ModularCompliance_transferOwnership["ModularCompliance.transferOwnership()"]:::safeFunc
  ROLE_owner -->|can_invoke| F_ModularCompliance_transferOwnership
  F_ModularCompliance_transferOwnership -.->|grants_role| ROLE_owner
  F_ModularCompliance_bindToken["ModularCompliance.bindToken()"]:::safeFunc
  ROLE_owner -->|can_invoke| F_ModularCompliance_bindToken
  F_ModularCompliance_addModule["ModularCompliance.addModule()"]:::safeFunc
  ROLE_owner -->|can_invoke| F_ModularCompliance_addModule
  F_ModularCompliance_removeModule["ModularCompliance.removeModule()"]:::safeFunc
  ROLE_owner -->|can_invoke| F_ModularCompliance_removeModule
  F_ModularCompliance_setMaxBalance["ModularCompliance.setMaxBalance()"]:::safeFunc
  ROLE_owner -->|can_invoke| F_ModularCompliance_setMaxBalance
  F_ModularCompliance_transferred["ModularCompliance.transferred()"]:::safeFunc
  ROLE_bound_token(["Role: bound_token"]):::role
  ROLE_bound_token -->|can_invoke| F_ModularCompliance_transferred
  F_ModularCompliance_created["ModularCompliance.created()"]:::safeFunc
  ROLE_bound_token -->|can_invoke| F_ModularCompliance_created
  F_ModularCompliance_destroyed["ModularCompliance.destroyed()"]:::safeFunc
  ROLE_bound_token -->|can_invoke| F_ModularCompliance_destroyed
  F_TREXToken_addAgent["TREXToken.addAgent()"]:::vulnFunc
  ROLE_public -->|can_invoke| F_TREXToken_addAgent
  F_TREXToken_addAgent -.->|grants_role| ROLE_agent
  F_TREXToken_removeAgent["TREXToken.removeAgent()"]:::safeFunc
  ROLE_owner -->|can_invoke| F_TREXToken_removeAgent
  F_TREXToken_transferOwnership["TREXToken.transferOwnership()"]:::safeFunc
  ROLE_owner -->|can_invoke| F_TREXToken_transferOwnership
  F_TREXToken_transferOwnership -.->|grants_role| ROLE_owner
  F_TREXToken_setIdentityRegistry["TREXToken.setIdentityRegistry()"]:::safeFunc
  ROLE_owner -->|can_invoke| F_TREXToken_setIdentityRegistry
  F_TREXToken_setCompliance["TREXToken.setCompliance()"]:::safeFunc
  ROLE_owner -->|can_invoke| F_TREXToken_setCompliance
  F_TREXToken_pause["TREXToken.pause()"]:::safeFunc
  ROLE_agent -->|can_invoke| F_TREXToken_pause
  F_TREXToken_unpause["TREXToken.unpause()"]:::safeFunc
  ROLE_agent -->|can_invoke| F_TREXToken_unpause
  F_TREXToken_setAddressFrozen["TREXToken.setAddressFrozen()"]:::safeFunc
  ROLE_agent -->|can_invoke| F_TREXToken_setAddressFrozen
  F_TREXToken_freezePartialTokens["TREXToken.freezePartialTokens()"]:::safeFunc
  ROLE_agent -->|can_invoke| F_TREXToken_freezePartialTokens
  F_TREXToken_unfreezePartialTokens["TREXToken.unfreezePartialTokens()"]:::safeFunc
  ROLE_agent -->|can_invoke| F_TREXToken_unfreezePartialTokens
  F_TREXToken_forcedTransfer["TREXToken.forcedTransfer()"]:::safeFunc
  ROLE_agent -->|can_invoke| F_TREXToken_forcedTransfer
  F_TREXToken_mint["TREXToken.mint()"]:::safeFunc
  ROLE_agent -->|can_invoke| F_TREXToken_mint
  F_TREXToken_burn["TREXToken.burn()"]:::safeFunc
  ROLE_agent -->|can_invoke| F_TREXToken_burn
  F_TREXToken_recoveryAddress["TREXToken.recoveryAddress()"]:::safeFunc
  ROLE_agent -->|can_invoke| F_TREXToken_recoveryAddress
  F_TREXToken_transfer["TREXToken.transfer()"]:::safeFunc
  ROLE_public -->|can_invoke| F_TREXToken_transfer
```
