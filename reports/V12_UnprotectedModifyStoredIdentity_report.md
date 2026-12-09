# PrivilegeRWA Security Verification Report: `V12_UnprotectedModifyStoredIdentity.sol`

## 1. Executive Summary
- **Target Contract Suite:** `benchmark/variants/V12_UnprotectedModifyStoredIdentity.sol`
- **Contracts Analyzed:** 6 (`ClaimTopicsRegistry, TrustedIssuersRegistry, IdentityRegistryStorage, IdentityRegistry, ModularCompliance, TREXToken`)
- **Entry-Point Functions Reconstructed:** 45
- **Privilege Graph Size:** 82 nodes, 109 edges
- **Unauthorized-Control Paths / Findings Flagged:** **1**
- **Formal Exploit Validation Verdict:** **1/1 VERIFIED EXPLOITABLE** (`100.0%` Executable EVM Evidence Rate)
- **Synthesized Foundry & Halmos Test Harness:** `/Users/anyada/Library/CloudStorage/GoogleDrive-ay67295@gmail.com/My Drive/Course Material/Computer Science/IITD/COL862/COL862-Project/reports/exploits/Exploit_V12_UnprotectedModifyStoredIdentity.t.sol`

## 2. Reconstructed Role-Permission Matrix

| Contract.Function | Effective Roles (Slither) | Expected Roles (AI Reasoner) | Policy Rule | Risk Level | Status |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `ClaimTopicsRegistry.transferOwnership` | `owner` | `owner` | `POL-ROLE-01` | CRITICAL | **VERIFIED** |
| `ClaimTopicsRegistry.addClaimTopic` | `owner` | `owner` | `POL-REG-01` | HIGH | **VERIFIED** |
| `ClaimTopicsRegistry.removeClaimTopic` | `owner` | `owner` | `POL-REG-01` | CRITICAL | **VERIFIED** |
| `TrustedIssuersRegistry.transferOwnership` | `owner` | `owner` | `POL-ROLE-01` | CRITICAL | **VERIFIED** |
| `TrustedIssuersRegistry.addTrustedIssuer` | `owner` | `owner` | `POL-REG-01` | CRITICAL | **VERIFIED** |
| `TrustedIssuersRegistry.removeTrustedIssuer` | `owner` | `owner` | `POL-REG-01` | CRITICAL | **VERIFIED** |
| `TrustedIssuersRegistry.updateIssuerClaimTopics` | `owner` | `owner` | `POL-REG-01` | CRITICAL | **VERIFIED** |
| `IdentityRegistryStorage.transferOwnership` | `owner` | `owner` | `POL-ROLE-01` | CRITICAL | **VERIFIED** |
| `IdentityRegistryStorage.bindIdentityRegistry` | `owner` | `owner` | `POL-REG-01` | CRITICAL | **VERIFIED** |
| `IdentityRegistryStorage.unbindIdentityRegistry` | `owner` | `owner` | `POL-REG-01` | CRITICAL | **VERIFIED** |
| `IdentityRegistryStorage.addIdentityToStorage` | `bound_identity_registry` | `bound_identity_registry` | `POL-ID-02` | CRITICAL | **VERIFIED** |
| `IdentityRegistryStorage.modifyStoredIdentity` | `public` | `bound_identity_registry` | `POL-ID-02` | CRITICAL | **UNSAFE** |
| `IdentityRegistryStorage.removeIdentityFromStorage` | `bound_identity_registry` | `bound_identity_registry` | `POL-ID-02` | CRITICAL | **VERIFIED** |
| `IdentityRegistry.addAgent` | `owner` | `owner` | `POL-ROLE-01` | CRITICAL | **VERIFIED** |
| `IdentityRegistry.removeAgent` | `owner` | `owner` | `POL-ROLE-01` | HIGH | **VERIFIED** |
| `IdentityRegistry.transferOwnership` | `owner` | `owner` | `POL-ROLE-01` | CRITICAL | **VERIFIED** |
| `IdentityRegistry.setIdentityRegistryStorage` | `owner` | `owner` | `POL-REG-01` | CRITICAL | **VERIFIED** |
| `IdentityRegistry.setClaimTopicsRegistry` | `owner` | `owner` | `POL-REG-01` | HIGH | **VERIFIED** |
| `IdentityRegistry.setTrustedIssuersRegistry` | `owner` | `owner` | `POL-REG-01` | CRITICAL | **VERIFIED** |
| `IdentityRegistry.registerIdentity` | `agent` | `agent` | `POL-ID-01` | CRITICAL | **VERIFIED** |
| `IdentityRegistry.updateIdentity` | `agent` | `agent` | `POL-ID-01` | CRITICAL | **VERIFIED** |
| `IdentityRegistry.deleteIdentity` | `agent` | `agent` | `POL-ID-01` | HIGH | **VERIFIED** |
| `ModularCompliance.transferOwnership` | `owner` | `owner` | `POL-ROLE-01` | CRITICAL | **VERIFIED** |
| `ModularCompliance.bindToken` | `owner` | `owner` | `POL-REG-01` | CRITICAL | **VERIFIED** |
| `ModularCompliance.addModule` | `owner` | `owner` | `POL-REG-01` | CRITICAL | **VERIFIED** |
| `ModularCompliance.removeModule` | `owner` | `owner` | `POL-REG-01` | CRITICAL | **VERIFIED** |
| `ModularCompliance.setMaxBalance` | `owner` | `owner` | `POL-REG-01` | HIGH | **VERIFIED** |
| `ModularCompliance.transferred` | `bound_token` | `bound_token` | `SYSTEM_CALLBACK` | LOW | **VERIFIED** |
| `ModularCompliance.created` | `bound_token` | `bound_token` | `SYSTEM_CALLBACK` | LOW | **VERIFIED** |
| `ModularCompliance.destroyed` | `bound_token` | `bound_token` | `SYSTEM_CALLBACK` | LOW | **VERIFIED** |
| `TREXToken.addAgent` | `owner` | `owner` | `POL-ROLE-01` | CRITICAL | **VERIFIED** |
| `TREXToken.removeAgent` | `owner` | `owner` | `POL-ROLE-01` | HIGH | **VERIFIED** |
| `TREXToken.transferOwnership` | `owner` | `owner` | `POL-ROLE-01` | CRITICAL | **VERIFIED** |
| `TREXToken.setIdentityRegistry` | `owner` | `owner` | `POL-REG-01` | CRITICAL | **VERIFIED** |
| `TREXToken.setCompliance` | `owner` | `owner` | `POL-REG-01` | CRITICAL | **VERIFIED** |
| `TREXToken.pause` | `agent` | `agent` | `POL-PAUSE-01` | MEDIUM | **VERIFIED** |
| `TREXToken.unpause` | `agent` | `agent` | `POL-PAUSE-01` | MEDIUM | **VERIFIED** |
| `TREXToken.setAddressFrozen` | `agent` | `agent` | `POL-ASSET-01` | HIGH | **VERIFIED** |
| `TREXToken.freezePartialTokens` | `agent` | `agent` | `POL-ASSET-01` | HIGH | **VERIFIED** |
| `TREXToken.unfreezePartialTokens` | `agent` | `agent` | `POL-ASSET-01` | HIGH | **VERIFIED** |
| `TREXToken.forcedTransfer` | `agent` | `agent` | `POL-ASSET-01` | CRITICAL | **VERIFIED** |
| `TREXToken.mint` | `agent` | `agent` | `POL-ASSET-01` | CRITICAL | **VERIFIED** |
| `TREXToken.burn` | `agent` | `agent` | `POL-ASSET-01` | CRITICAL | **VERIFIED** |
| `TREXToken.recoveryAddress` | `agent` | `agent` | `POL-REC-01` | CRITICAL | **VERIFIED** |
| `TREXToken.transfer` | `public` | `public` | `INVESTOR_STANDARD` | LOW | **VERIFIED** |

## 3. Detected Unauthorized-Control Paths & Mitigation Recommendations

### [PRWA-01] `IdentityRegistryStorage.modifyStoredIdentity` (MULTI_TX_PRIVILEGE_ESCALATION) — CRITICAL
- **Violated Policy Rule:** `POL-ID-02`
- **Expected Roles:** `['bound_identity_registry']`
- **Effective Roles Exposed:** `['public']`
- **Description:** Function 'IdentityRegistryStorage.modifyStoredIdentity' is callable by ['public'], violating policy POL-ID-02 which restricts access to ['bound_identity_registry'].
- **Synthesized Attack Path:**
  - `Tx1 (public): Call IdentityRegistryStorage.modifyStoredIdentity(victimWallet, attackerOnchainID) to spoof investor ONCHAINID binding`
  - `Tx2 (agent): Call TREXToken.recoveryAddress(victimWallet, attackerWallet, attackerOnchainID) to seize tokens`
- **Recommended Mitigation:** Restrict 'IdentityRegistryStorage.modifyStoredIdentity' to ['bound_identity_registry'] by adding the appropriate access-control modifier (e.g., onlyBoundIdentityRegistry).


## 4. Formal Exploit Validation & Executable Transaction-Level Evidence

### Formal Proof for `PRWA-01` (`IdentityRegistryStorage.modifyStoredIdentity`)
- **Z3 SMT Reachability Check:** `SAT (Reachable Counterexample Found)` (Witness: `{"caller_is_owner": false, "caller_is_agent": false, "caller_is_bound_identity_registry": false}`)
- **Live EVM Execution Verdict:** **VERIFIED_EXPLOITABLE**
- **On-Chain Property Falsified:** 2-step recovery hijack: attacker overwrote victim's stored ONCHAINID in Tx1 and seized 1,000 RWA tokens via recoveryAddress in Tx2.
- **Pre-Exploit State:** `{"victim_stored_onchain_id": "0xd41c057fd1c78805AAC12B0A94a405c0461A6FBb", "victim_balance_rwa": 1000.0, "attacker_new_wallet_balance_rwa": 0.0}`
- **Post-Exploit State:** `{"victim_stored_onchain_id": "0x0000000000000000000000000000000000000000", "victim_balance_rwa": 0.0, "attacker_new_wallet_balance_rwa": 1000.0}`

#### Executed On-Chain Transaction Trace (`py-evm`)

| Step | Caller Role | Target Contract & Call | Tx Hash | Block | Gas Used | Status |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| `Tx1` | `public (attacker)` | `IdentityRegistryStorage.modifyStoredIdentity(victim=0x6813Eb93.., attackerOnchainID=0xF1F6619B..)` | `0x1360cbc50fc0c43c...` | #16 | 29713 | **SUCCESS** |
| `Tx2` | `agent (recovery execution)` | `TREXToken.recoveryAddress(victim=0x6813Eb93.., attackerNewWallet=0xe1AB8145.., attackerOnchainID=0xF1F6619B..)` | `0x2389c9303156bc05...` | #17 | 146215 | **SUCCESS** |

## 5. Authorization & Privilege Graph Visualization

```mermaid
flowchart LR
  classDef role fill:#1e3a8a,stroke:#93c5fd,color:#ffffff,font-weight:bold;
  classDef safeFunc fill:#065f46,stroke:#6ee7b7,color:#ffffff;
  classDef vulnFunc fill:#991b1b,stroke:#fca5a5,color:#ffffff,stroke-width:3px;
  classDef stateVar fill:#374151,stroke:#d1d5db,color:#f3f4f6;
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
  F_IdentityRegistryStorage_modifyStoredIdentity["IdentityRegistryStorage.modifyStoredIdentity()"]:::vulnFunc
  ROLE_public -->|can_invoke| F_IdentityRegistryStorage_modifyStoredIdentity
  F_IdentityRegistryStorage_removeIdentityFromStorage["IdentityRegistryStorage.removeIdentityFromStorage()"]:::safeFunc
  ROLE_bound_identity_registry -->|can_invoke| F_IdentityRegistryStorage_removeIdentityFromStorage
  F_IdentityRegistry_addAgent["IdentityRegistry.addAgent()"]:::safeFunc
  ROLE_owner -->|can_invoke| F_IdentityRegistry_addAgent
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
  F_TREXToken_addAgent["TREXToken.addAgent()"]:::safeFunc
  ROLE_owner -->|can_invoke| F_TREXToken_addAgent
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
