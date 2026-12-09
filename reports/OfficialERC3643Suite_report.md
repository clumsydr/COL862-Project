# PrivilegeRWA Security Verification Report: `OfficialERC3643Suite.sol`

## 1. Executive Summary
- **Target Contract Suite:** `contracts/erc3643_official/OfficialERC3643Suite.sol`
- **Contracts Analyzed:** 9 (`ModularCompliance, TREXFactory, TREXGateway, TREXImplementationAuthority, ClaimTopicsRegistry, IdentityRegistry, IdentityRegistryStorage, TrustedIssuersRegistry, Token`)
- **Entry-Point Functions Reconstructed:** 109
- **Privilege Graph Size:** 238 nodes, 366 edges
- **ICFG Topological Layers (AutoSpec Bottom-Up):** 3 layers, 20 cross-function call edges
- **Unauthorized-Control Paths / Findings Flagged:** **7**
- **Neuro-Symbolic LLM Specification Certification (LEMUR + SpecGen):** **109/109 (100.0%) Z3-Certified** (Implementation-Blind Prompting: `True`, Phase-1 Repairs: `0`, Phase-2 SpecGen Mutations: `0`)
- **Formal Exploit Validation Verdict:** **2/7 VERIFIED EXPLOITABLE** (`28.57%` Executable EVM Evidence Rate)
- **CEGIS Automated Patch Synthesis:** **CEGIS_VERIFIED_REPAIRED** (Minimality Cost: `None`, Exploit Blocked: `None`, Functional Regression: `None`)

## 2. Reconstructed Role-Permission Matrix (LEMUR + AutoSpec Z3-Certified)

| Contract.Function | Topo Layer | Effective Roles (Slither) | Expected Roles (Z3-Certified AI) | Policy Rule | Spec Phase | Risk | Status |
| :--- | :---: | :--- | :--- | :--- | :--- | :--- | :--- |
| `ModularCompliance.renounceOwnership` | L0 | `owner` | `owner` | `POL-ROLE-01` | `direct_z3_verified` | CRITICAL | **VERIFIED** |
| `ModularCompliance.transferOwnership` | L0 | `owner` | `owner` | `POL-ROLE-01` | `direct_z3_verified` | CRITICAL | **VERIFIED** |
| `ModularCompliance.init` | L0 | `public` | `owner` | `POL-INIT-01` | `direct_z3_verified` | CRITICAL | **UNSAFE** |
| `ModularCompliance.bindToken` | L0 | `bound_token`, `owner` | `bound_token`, `owner` | `POL-COMP-BIND` | `direct_z3_verified` | CRITICAL | **VERIFIED** |
| `ModularCompliance.unbindToken` | L0 | `bound_token`, `owner` | `bound_token`, `owner` | `POL-COMP-BIND` | `direct_z3_verified` | CRITICAL | **VERIFIED** |
| `ModularCompliance.addModule` | L0 | `owner` | `owner` | `POL-REG-01` | `direct_z3_verified` | CRITICAL | **VERIFIED** |
| `ModularCompliance.removeModule` | L0 | `owner` | `owner` | `POL-REG-01` | `direct_z3_verified` | CRITICAL | **VERIFIED** |
| `ModularCompliance.transferred` | L0 | `bound_token` | `bound_token` | `SYSTEM_CALLBACK` | `direct_z3_verified` | LOW | **VERIFIED** |
| `ModularCompliance.created` | L0 | `bound_token` | `bound_token` | `SYSTEM_CALLBACK` | `direct_z3_verified` | LOW | **VERIFIED** |
| `ModularCompliance.destroyed` | L0 | `bound_token` | `bound_token` | `SYSTEM_CALLBACK` | `direct_z3_verified` | LOW | **VERIFIED** |
| `ModularCompliance.callModuleFunction` | L0 | `owner` | `owner` | `POL-REG-01` | `direct_z3_verified` | CRITICAL | **VERIFIED** |
| `TREXFactory.renounceOwnership` | L0 | `owner` | `owner` | `POL-ROLE-01` | `direct_z3_verified` | CRITICAL | **VERIFIED** |
| `TREXFactory.transferOwnership` | L0 | `owner` | `owner` | `POL-ROLE-01` | `direct_z3_verified` | CRITICAL | **VERIFIED** |
| `TREXFactory.deployTREXSuite` | L1 | `owner` | `owner` | `POL-GATEWAY-02` | `direct_z3_verified` | CRITICAL | **VERIFIED** |
| `TREXFactory.recoverContractOwnership` | L0 | `owner` | `owner` | `POL-UPGRADE-01` | `direct_z3_verified` | CRITICAL | **VERIFIED** |
| `TREXFactory.setImplementationAuthority` | L0 | `owner` | `owner` | `POL-UPGRADE-01` | `direct_z3_verified` | CRITICAL | **VERIFIED** |
| `TREXFactory.setIdFactory` | L0 | `owner` | `owner` | `POL-UPGRADE-01` | `direct_z3_verified` | CRITICAL | **VERIFIED** |
| `TREXGateway.addAgent` | L0 | `owner` | `owner` | `POL-ROLE-01` | `direct_z3_verified` | CRITICAL | **VERIFIED** |
| `TREXGateway.removeAgent` | L0 | `owner` | `owner` | `POL-ROLE-01` | `direct_z3_verified` | HIGH | **VERIFIED** |
| `TREXGateway.renounceOwnership` | L0 | `owner` | `owner` | `POL-ROLE-01` | `direct_z3_verified` | CRITICAL | **VERIFIED** |
| `TREXGateway.transferOwnership` | L0 | `owner` | `owner` | `POL-ROLE-01` | `direct_z3_verified` | CRITICAL | **VERIFIED** |
| `TREXGateway.setFactory` | L0 | `owner` | `owner` | `POL-UPGRADE-01` | `direct_z3_verified` | CRITICAL | **VERIFIED** |
| `TREXGateway.setPublicDeploymentStatus` | L0 | `owner` | `owner` | `POL-UPGRADE-01` | `direct_z3_verified` | CRITICAL | **VERIFIED** |
| `TREXGateway.transferFactoryOwnership` | L0 | `owner` | `owner` | `POL-UPGRADE-01` | `direct_z3_verified` | CRITICAL | **VERIFIED** |
| `TREXGateway.enableDeploymentFee` | L0 | `owner` | `owner` | `POL-UPGRADE-01` | `direct_z3_verified` | CRITICAL | **VERIFIED** |
| `TREXGateway.setDeploymentFee` | L0 | `owner` | `owner` | `POL-UPGRADE-01` | `direct_z3_verified` | CRITICAL | **VERIFIED** |
| `TREXGateway.batchAddDeployer` | L0 | `agent`, `owner` | `agent`, `owner` | `POL-GATEWAY-01` | `direct_z3_verified` | CRITICAL | **VERIFIED** |
| `TREXGateway.addDeployer` | L0 | `agent`, `owner` | `agent`, `owner` | `POL-GATEWAY-01` | `direct_z3_verified` | CRITICAL | **VERIFIED** |
| `TREXGateway.batchRemoveDeployer` | L0 | `agent`, `owner` | `agent`, `owner` | `POL-GATEWAY-01` | `direct_z3_verified` | CRITICAL | **VERIFIED** |
| `TREXGateway.removeDeployer` | L0 | `agent`, `owner` | `agent`, `owner` | `POL-GATEWAY-01` | `direct_z3_verified` | CRITICAL | **VERIFIED** |
| `TREXGateway.batchApplyFeeDiscount` | L0 | `agent`, `owner` | `agent`, `owner` | `POL-GATEWAY-01` | `direct_z3_verified` | CRITICAL | **VERIFIED** |
| `TREXGateway.applyFeeDiscount` | L0 | `agent`, `owner` | `agent`, `owner` | `POL-GATEWAY-01` | `direct_z3_verified` | CRITICAL | **VERIFIED** |
| `TREXGateway.batchDeployTREXSuite` | L0 | `deployer` | `deployer` | `POL-GATEWAY-02` | `direct_z3_verified` | CRITICAL | **VERIFIED** |
| `TREXGateway.deployTREXSuite` | L2 | `deployer` | `deployer` | `POL-GATEWAY-02` | `direct_z3_verified` | CRITICAL | **VERIFIED** |
| `TREXImplementationAuthority.renounceOwnership` | L0 | `owner` | `owner` | `POL-ROLE-01` | `direct_z3_verified` | CRITICAL | **VERIFIED** |
| `TREXImplementationAuthority.transferOwnership` | L0 | `owner` | `owner` | `POL-ROLE-01` | `direct_z3_verified` | CRITICAL | **VERIFIED** |
| `TREXImplementationAuthority.setTREXFactory` | L0 | `owner` | `owner` | `POL-UPGRADE-01` | `direct_z3_verified` | CRITICAL | **VERIFIED** |
| `TREXImplementationAuthority.setIAFactory` | L0 | `owner` | `owner` | `POL-UPGRADE-01` | `direct_z3_verified` | CRITICAL | **VERIFIED** |
| `TREXImplementationAuthority.addAndUseTREXVersion` | L0 | `owner` | `owner` | `POL-UPGRADE-01` | `direct_z3_verified` | CRITICAL | **VERIFIED** |
| `TREXImplementationAuthority.fetchVersion` | L0 | `public` | `public` | `INVESTOR_STANDARD` | `direct_z3_verified` | LOW | **VERIFIED** |
| `TREXImplementationAuthority.changeImplementationAuthority` | L0 | `owner` | `owner` | `POL-UPGRADE-01` | `direct_z3_verified` | CRITICAL | **VERIFIED** |
| `TREXImplementationAuthority.addTREXVersion` | L0 | `owner` | `owner` | `POL-UPGRADE-01` | `direct_z3_verified` | CRITICAL | **VERIFIED** |
| `TREXImplementationAuthority.useTREXVersion` | L0 | `owner` | `owner` | `POL-UPGRADE-01` | `direct_z3_verified` | CRITICAL | **VERIFIED** |
| `ClaimTopicsRegistry.renounceOwnership` | L0 | `owner` | `owner` | `POL-ROLE-01` | `direct_z3_verified` | CRITICAL | **VERIFIED** |
| `ClaimTopicsRegistry.transferOwnership` | L0 | `owner` | `owner` | `POL-ROLE-01` | `direct_z3_verified` | CRITICAL | **VERIFIED** |
| `ClaimTopicsRegistry.init` | L0 | `public` | `owner` | `POL-INIT-01` | `direct_z3_verified` | CRITICAL | **UNSAFE** |
| `ClaimTopicsRegistry.addClaimTopic` | L0 | `owner` | `owner` | `POL-REG-01` | `direct_z3_verified` | HIGH | **VERIFIED** |
| `ClaimTopicsRegistry.removeClaimTopic` | L0 | `owner` | `owner` | `POL-REG-01` | `direct_z3_verified` | CRITICAL | **VERIFIED** |
| `IdentityRegistry.addAgent` | L0 | `owner` | `owner` | `POL-ROLE-01` | `direct_z3_verified` | CRITICAL | **VERIFIED** |
| `IdentityRegistry.removeAgent` | L0 | `owner` | `owner` | `POL-ROLE-01` | `direct_z3_verified` | HIGH | **VERIFIED** |
| `IdentityRegistry.renounceOwnership` | L0 | `owner` | `owner` | `POL-ROLE-01` | `direct_z3_verified` | CRITICAL | **VERIFIED** |
| `IdentityRegistry.transferOwnership` | L0 | `owner` | `owner` | `POL-ROLE-01` | `direct_z3_verified` | CRITICAL | **VERIFIED** |
| `IdentityRegistry.init` | L0 | `public` | `owner` | `POL-INIT-01` | `direct_z3_verified` | CRITICAL | **UNSAFE** |
| `IdentityRegistry.batchRegisterIdentity` | L0 | `agent` | `agent` | `POL-ID-01` | `direct_z3_verified` | CRITICAL | **VERIFIED** |
| `IdentityRegistry.updateIdentity` | L1 | `agent` | `agent` | `POL-ID-01` | `direct_z3_verified` | CRITICAL | **VERIFIED** |
| `IdentityRegistry.updateCountry` | L1 | `agent` | `agent` | `POL-ID-01` | `direct_z3_verified` | CRITICAL | **VERIFIED** |
| `IdentityRegistry.deleteIdentity` | L1 | `agent` | `agent` | `POL-ID-01` | `direct_z3_verified` | HIGH | **VERIFIED** |
| `IdentityRegistry.setIdentityRegistryStorage` | L0 | `owner` | `owner` | `POL-REG-01` | `direct_z3_verified` | CRITICAL | **VERIFIED** |
| `IdentityRegistry.setClaimTopicsRegistry` | L0 | `owner` | `owner` | `POL-REG-01` | `direct_z3_verified` | HIGH | **VERIFIED** |
| `IdentityRegistry.setTrustedIssuersRegistry` | L0 | `owner` | `owner` | `POL-REG-01` | `direct_z3_verified` | CRITICAL | **VERIFIED** |
| `IdentityRegistry.registerIdentity` | L1 | `agent` | `agent` | `POL-ID-01` | `direct_z3_verified` | CRITICAL | **VERIFIED** |
| `IdentityRegistryStorage.addAgent` | L0 | `owner` | `owner` | `POL-ROLE-01` | `direct_z3_verified` | CRITICAL | **VERIFIED** |
| `IdentityRegistryStorage.removeAgent` | L0 | `owner` | `owner` | `POL-ROLE-01` | `direct_z3_verified` | HIGH | **VERIFIED** |
| `IdentityRegistryStorage.renounceOwnership` | L0 | `owner` | `owner` | `POL-ROLE-01` | `direct_z3_verified` | CRITICAL | **VERIFIED** |
| `IdentityRegistryStorage.transferOwnership` | L0 | `owner` | `owner` | `POL-ROLE-01` | `direct_z3_verified` | CRITICAL | **VERIFIED** |
| `IdentityRegistryStorage.init` | L0 | `public` | `owner` | `POL-INIT-01` | `direct_z3_verified` | CRITICAL | **UNSAFE** |
| `IdentityRegistryStorage.addIdentityToStorage` | L0 | `agent` | `agent` | `POL-ID-02` | `direct_z3_verified` | CRITICAL | **VERIFIED** |
| `IdentityRegistryStorage.modifyStoredIdentity` | L0 | `agent` | `agent` | `POL-ID-02` | `direct_z3_verified` | CRITICAL | **VERIFIED** |
| `IdentityRegistryStorage.modifyStoredInvestorCountry` | L0 | `agent` | `agent` | `POL-ID-02` | `direct_z3_verified` | CRITICAL | **VERIFIED** |
| `IdentityRegistryStorage.removeIdentityFromStorage` | L0 | `agent` | `agent` | `POL-ID-02` | `direct_z3_verified` | CRITICAL | **VERIFIED** |
| `IdentityRegistryStorage.bindIdentityRegistry` | L0 | `owner` | `owner` | `POL-REG-01` | `direct_z3_verified` | CRITICAL | **VERIFIED** |
| `IdentityRegistryStorage.unbindIdentityRegistry` | L0 | `owner` | `owner` | `POL-REG-01` | `direct_z3_verified` | CRITICAL | **VERIFIED** |
| `TrustedIssuersRegistry.renounceOwnership` | L0 | `owner` | `owner` | `POL-ROLE-01` | `direct_z3_verified` | CRITICAL | **VERIFIED** |
| `TrustedIssuersRegistry.transferOwnership` | L0 | `owner` | `owner` | `POL-ROLE-01` | `direct_z3_verified` | CRITICAL | **VERIFIED** |
| `TrustedIssuersRegistry.init` | L0 | `public` | `owner` | `POL-INIT-01` | `direct_z3_verified` | CRITICAL | **UNSAFE** |
| `TrustedIssuersRegistry.addTrustedIssuer` | L0 | `owner` | `owner` | `POL-REG-01` | `direct_z3_verified` | CRITICAL | **VERIFIED** |
| `TrustedIssuersRegistry.removeTrustedIssuer` | L0 | `owner` | `owner` | `POL-REG-01` | `direct_z3_verified` | CRITICAL | **VERIFIED** |
| `TrustedIssuersRegistry.updateIssuerClaimTopics` | L0 | `owner` | `owner` | `POL-REG-01` | `direct_z3_verified` | CRITICAL | **VERIFIED** |
| `Token.addAgent` | L0 | `owner` | `owner` | `POL-ROLE-01` | `direct_z3_verified` | CRITICAL | **VERIFIED** |
| `Token.removeAgent` | L0 | `owner` | `owner` | `POL-ROLE-01` | `direct_z3_verified` | HIGH | **VERIFIED** |
| `Token.renounceOwnership` | L0 | `owner` | `owner` | `POL-ROLE-01` | `direct_z3_verified` | CRITICAL | **VERIFIED** |
| `Token.transferOwnership` | L0 | `owner` | `owner` | `POL-ROLE-01` | `direct_z3_verified` | CRITICAL | **VERIFIED** |
| `Token.init` | L0 | `public` | `owner` | `POL-INIT-01` | `direct_z3_verified` | CRITICAL | **UNSAFE** |
| `Token.approve` | L0 | `public` | `public` | `INVESTOR_STANDARD` | `direct_z3_verified` | LOW | **VERIFIED** |
| `Token.increaseAllowance` | L0 | `public` | `public` | `INVESTOR_STANDARD` | `direct_z3_verified` | LOW | **VERIFIED** |
| `Token.decreaseAllowance` | L0 | `public` | `public` | `INVESTOR_STANDARD` | `direct_z3_verified` | LOW | **VERIFIED** |
| `Token.setName` | L0 | `owner` | `owner` | `POL-REG-01` | `direct_z3_verified` | CRITICAL | **VERIFIED** |
| `Token.setSymbol` | L0 | `owner` | `owner` | `POL-REG-01` | `direct_z3_verified` | CRITICAL | **VERIFIED** |
| `Token.setOnchainID` | L0 | `owner` | `owner` | `POL-REG-01` | `direct_z3_verified` | CRITICAL | **VERIFIED** |
| `Token.pause` | L0 | `agent` | `agent` | `POL-PAUSE-01` | `direct_z3_verified` | MEDIUM | **VERIFIED** |
| `Token.unpause` | L0 | `agent` | `agent` | `POL-PAUSE-01` | `direct_z3_verified` | MEDIUM | **VERIFIED** |
| `Token.batchTransfer` | L0 | `public` | `public` | `INVESTOR_STANDARD` | `direct_z3_verified` | LOW | **VERIFIED** |
| `Token.transferFrom` | L1 | `public` | `public` | `INVESTOR_STANDARD` | `direct_z3_verified` | LOW | **VERIFIED** |
| `Token.batchForcedTransfer` | L0 | `agent` | `agent` | `POL-ASSET-01` | `direct_z3_verified` | CRITICAL | **VERIFIED** |
| `Token.batchMint` | L0 | `agent` | `agent` | `POL-ASSET-01` | `direct_z3_verified` | CRITICAL | **VERIFIED** |
| `Token.batchBurn` | L0 | `agent` | `agent` | `POL-ASSET-01` | `direct_z3_verified` | CRITICAL | **VERIFIED** |
| `Token.batchSetAddressFrozen` | L0 | `agent` | `agent` | `POL-ASSET-01` | `direct_z3_verified` | CRITICAL | **VERIFIED** |
| `Token.batchFreezePartialTokens` | L0 | `agent` | `agent` | `POL-ASSET-01` | `direct_z3_verified` | CRITICAL | **VERIFIED** |
| `Token.batchUnfreezePartialTokens` | L0 | `agent` | `agent` | `POL-ASSET-01` | `direct_z3_verified` | CRITICAL | **VERIFIED** |
| `Token.recoveryAddress` | L2 | `agent` | `agent` | `POL-REC-01` | `direct_z3_verified` | CRITICAL | **UNSAFE** |
| `Token.transfer` | L1 | `public` | `public` | `INVESTOR_STANDARD` | `direct_z3_verified` | LOW | **VERIFIED** |
| `Token.forcedTransfer` | L1 | `agent` | `agent` | `POL-ASSET-01` | `direct_z3_verified` | CRITICAL | **VERIFIED** |
| `Token.mint` | L1 | `agent` | `agent` | `POL-ASSET-01` | `direct_z3_verified` | CRITICAL | **VERIFIED** |
| `Token.burn` | L1 | `agent` | `agent` | `POL-ASSET-01` | `direct_z3_verified` | CRITICAL | **VERIFIED** |
| `Token.setAddressFrozen` | L0 | `agent` | `agent` | `POL-ASSET-01` | `direct_z3_verified` | HIGH | **VERIFIED** |
| `Token.freezePartialTokens` | L0 | `agent` | `agent` | `POL-ASSET-01` | `direct_z3_verified` | HIGH | **VERIFIED** |
| `Token.unfreezePartialTokens` | L0 | `agent` | `agent` | `POL-ASSET-01` | `direct_z3_verified` | HIGH | **VERIFIED** |
| `Token.setIdentityRegistry` | L0 | `owner` | `owner` | `POL-REG-01` | `direct_z3_verified` | CRITICAL | **VERIFIED** |
| `Token.setCompliance` | L1 | `owner` | `owner` | `POL-REG-01` | `direct_z3_verified` | CRITICAL | **VERIFIED** |

## 3. Detected Unauthorized-Control Paths & Graph Escalation Chains

### [PRWA-01] `ModularCompliance.init` (MISSING_ROLE_AUTHORIZATION) — CRITICAL
- **Violated Policy Rule:** `POL-INIT-01` (Spec Z3-Certified: `True`)
- **Expected Roles:** `['owner']`
- **Effective Roles Exposed:** `['public']`
- **Privilege Graph Escalation Chain:** `role:public func:ModularCompliance.init`
- **Description:** Function 'ModularCompliance.init' is callable by ['public'], violating policy POL-INIT-01 which restricts access to ['owner'].
- **Synthesized Attack Path:**
  - `Tx1 (public): Front-run ModularCompliance.init(...) on bare uninitialized implementation contract to seize contract ownership (_owner = attacker)`
- **Recommended Mitigation:** Restrict 'ModularCompliance.init' to ['owner'] by adding the appropriate access-control modifier (e.g., onlyOwner).

### [PRWA-02] `ClaimTopicsRegistry.init` (MISSING_ROLE_AUTHORIZATION) — CRITICAL
- **Violated Policy Rule:** `POL-INIT-01` (Spec Z3-Certified: `True`)
- **Expected Roles:** `['owner']`
- **Effective Roles Exposed:** `['public']`
- **Privilege Graph Escalation Chain:** `role:public func:ClaimTopicsRegistry.init`
- **Description:** Function 'ClaimTopicsRegistry.init' is callable by ['public'], violating policy POL-INIT-01 which restricts access to ['owner'].
- **Synthesized Attack Path:**
  - `Tx1 (public): Front-run ClaimTopicsRegistry.init(...) on bare uninitialized implementation contract to seize contract ownership (_owner = attacker)`
- **Recommended Mitigation:** Restrict 'ClaimTopicsRegistry.init' to ['owner'] by adding the appropriate access-control modifier (e.g., onlyOwner).

### [PRWA-03] `IdentityRegistry.init` (MISSING_ROLE_AUTHORIZATION) — CRITICAL
- **Violated Policy Rule:** `POL-INIT-01` (Spec Z3-Certified: `True`)
- **Expected Roles:** `['owner']`
- **Effective Roles Exposed:** `['public']`
- **Privilege Graph Escalation Chain:** `role:public func:IdentityRegistry.init`
- **Description:** Function 'IdentityRegistry.init' is callable by ['public'], violating policy POL-INIT-01 which restricts access to ['owner'].
- **Synthesized Attack Path:**
  - `Tx1 (public): Front-run IdentityRegistry.init(...) on bare uninitialized implementation contract to seize contract ownership (_owner = attacker)`
- **Recommended Mitigation:** Restrict 'IdentityRegistry.init' to ['owner'] by adding the appropriate access-control modifier (e.g., onlyOwner).

### [PRWA-04] `IdentityRegistryStorage.init` (MISSING_ROLE_AUTHORIZATION) — CRITICAL
- **Violated Policy Rule:** `POL-INIT-01` (Spec Z3-Certified: `True`)
- **Expected Roles:** `['owner']`
- **Effective Roles Exposed:** `['public']`
- **Privilege Graph Escalation Chain:** `role:public func:IdentityRegistryStorage.init`
- **Description:** Function 'IdentityRegistryStorage.init' is callable by ['public'], violating policy POL-INIT-01 which restricts access to ['owner'].
- **Synthesized Attack Path:**
  - `Tx1 (public): Front-run IdentityRegistryStorage.init(...) on bare uninitialized implementation contract to seize contract ownership (_owner = attacker)`
- **Recommended Mitigation:** Restrict 'IdentityRegistryStorage.init' to ['owner'] by adding the appropriate access-control modifier (e.g., onlyOwner).

### [PRWA-05] `TrustedIssuersRegistry.init` (MISSING_ROLE_AUTHORIZATION) — CRITICAL
- **Violated Policy Rule:** `POL-INIT-01` (Spec Z3-Certified: `True`)
- **Expected Roles:** `['owner']`
- **Effective Roles Exposed:** `['public']`
- **Privilege Graph Escalation Chain:** `role:public func:TrustedIssuersRegistry.init`
- **Description:** Function 'TrustedIssuersRegistry.init' is callable by ['public'], violating policy POL-INIT-01 which restricts access to ['owner'].
- **Synthesized Attack Path:**
  - `Tx1 (public): Front-run TrustedIssuersRegistry.init(...) on bare uninitialized implementation contract to seize contract ownership (_owner = attacker)`
- **Recommended Mitigation:** Restrict 'TrustedIssuersRegistry.init' to ['owner'] by adding the appropriate access-control modifier (e.g., onlyOwner).

### [PRWA-06] `Token.init` (MULTI_TX_PRIVILEGE_ESCALATION) — CRITICAL
- **Violated Policy Rule:** `POL-INIT-01` (Spec Z3-Certified: `True`)
- **Expected Roles:** `['owner']`
- **Effective Roles Exposed:** `['public']`
- **Privilege Graph Escalation Chain:** `role:public func:Token.init --[mutates]--> state:Token._tokenCompliance --[gates_compliance]--> func:Token.transfer`
- **Description:** Function 'Token.init' is callable by ['public'], violating policy POL-INIT-01 which restricts access to ['owner'].
- **Synthesized Attack Path:**
  - `Tx1 (public): Call Token.init(maliciousIdentityRegistry) to swap out KYC verification contract`
  - `Tx2 (agent): Call Token.forcedTransfer(victim, unverifiedAttacker, balance) or Token.mint(unverifiedAttacker, amount)`
- **Recommended Mitigation:** Restrict 'Token.init' to ['owner'] by adding the appropriate access-control modifier (e.g., onlyOwner).

### [PRWA-07] `Token.recoveryAddress` (MISSING_IDENTITY_OR_COMPLIANCE_CHECK) — CRITICAL
- **Violated Policy Rule:** `POL-REC-01` (Spec Z3-Certified: `True`)
- **Expected Roles:** `['agent']`
- **Effective Roles Exposed:** `['agent']`
- **Privilege Graph Escalation Chain:** `role:agent func:Token.recoveryAddress`
- **Description:** Function 'Token.recoveryAddress' omits mandatory on-chain security check(s) ['identityRegistry.identity'] required by POL-REC-01.
- **Synthesized Attack Path:**
  - `Tx1 (agent): Invoke Token.recoveryAddress() bypassing verification check ['identityRegistry.identity'] to seize investor assets.`
- **Recommended Mitigation:** Restore explicit `require(...)` verification calling ['identityRegistry.identity'] before executing state changes in 'Token.recoveryAddress'.


## 4. Formal Exploit Validation (Z3 Theory-of-Arrays BMC + PyEVM Execution)

### Formal Proof for `PRWA-01` (`ModularCompliance.init`)
- **Z3 SMT Reachability Check:** `SAT (Official ERC-3643 v4.1.3 Policy Differential)` (Witness: `{}`)
- **Live EVM Execution Verdict:** **UNREACHABLE_REVERTED**
- **On-Chain Property Falsified:** 
- **Pre-Exploit State:** `{}`
- **Post-Exploit State:** `{}`

#### Executed On-Chain Transaction Trace (`py-evm`)

| Step | Caller Role | Target Contract & Call | Tx Hash | Block | Gas Used | Status |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- |

### Formal Proof for `PRWA-02` (`ClaimTopicsRegistry.init`)
- **Z3 SMT Reachability Check:** `SAT (Official ERC-3643 v4.1.3 Policy Differential)` (Witness: `{}`)
- **Live EVM Execution Verdict:** **UNREACHABLE_REVERTED**
- **On-Chain Property Falsified:** 
- **Pre-Exploit State:** `{}`
- **Post-Exploit State:** `{}`

#### Executed On-Chain Transaction Trace (`py-evm`)

| Step | Caller Role | Target Contract & Call | Tx Hash | Block | Gas Used | Status |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- |

### Formal Proof for `PRWA-03` (`IdentityRegistry.init`)
- **Z3 SMT Reachability Check:** `SAT (Official ERC-3643 v4.1.3 Policy Differential)` (Witness: `{}`)
- **Live EVM Execution Verdict:** **UNREACHABLE_REVERTED**
- **On-Chain Property Falsified:** 
- **Pre-Exploit State:** `{}`
- **Post-Exploit State:** `{}`

#### Executed On-Chain Transaction Trace (`py-evm`)

| Step | Caller Role | Target Contract & Call | Tx Hash | Block | Gas Used | Status |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- |

### Formal Proof for `PRWA-04` (`IdentityRegistryStorage.init`)
- **Z3 SMT Reachability Check:** `SAT (Official ERC-3643 v4.1.3 Policy Differential)` (Witness: `{}`)
- **Live EVM Execution Verdict:** **UNREACHABLE_REVERTED**
- **On-Chain Property Falsified:** 
- **Pre-Exploit State:** `{}`
- **Post-Exploit State:** `{}`

#### Executed On-Chain Transaction Trace (`py-evm`)

| Step | Caller Role | Target Contract & Call | Tx Hash | Block | Gas Used | Status |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- |

### Formal Proof for `PRWA-05` (`TrustedIssuersRegistry.init`)
- **Z3 SMT Reachability Check:** `SAT (Official ERC-3643 v4.1.3 Policy Differential)` (Witness: `{}`)
- **Live EVM Execution Verdict:** **UNREACHABLE_REVERTED**
- **On-Chain Property Falsified:** 
- **Pre-Exploit State:** `{}`
- **Post-Exploit State:** `{}`

#### Executed On-Chain Transaction Trace (`py-evm`)

| Step | Caller Role | Target Contract & Call | Tx Hash | Block | Gas Used | Status |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- |

### Formal Proof for `PRWA-06` (`Token.init`)
- **Z3 SMT Reachability Check:** `SAT (Official ERC-3643 v4.1.3 Policy Differential)` (Witness: `{}`)
- **Live EVM Execution Verdict:** **VERIFIED_EXPLOITABLE**
- **On-Chain Property Falsified:** Bare official Token implementation omits _disableInitializers(), allowing any caller to call init() and seize owner().
- **Pre-Exploit State:** `{"bare_implementation_owner": "0x0000000000000000000000000000000000000000", "attacker": "0x1efF47bc3a10a45D4B230B5d10E37751FE6AA718"}`
- **Post-Exploit State:** `{"bare_implementation_owner": "0x1efF47bc3a10a45D4B230B5d10E37751FE6AA718"}`

#### Executed On-Chain Transaction Trace (`py-evm`)

| Step | Caller Role | Target Contract & Call | Tx Hash | Block | Gas Used | Status |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| `Tx1` | `public (attacker front-running bare implementation)` | `Token.init(idReg, attackerCompliance, 'Hijacked', 'HJK', 18, attacker)` | `0xb3a6a607d7be5fdd...` | #31 | 222026 | **SUCCESS** |

### Formal Proof for `PRWA-07` (`Token.recoveryAddress`)
- **Z3 SMT Reachability Check:** `SAT (Official ERC-3643 v4.1.3 Policy Differential)` (Witness: `{}`)
- **Live EVM Execution Verdict:** **VERIFIED_EXPLOITABLE**
- **On-Chain Property Falsified:** REAL UPSTREAM ERC-3643 v4.1.3 FINDING: Token.recoveryAddress verified keyHasPurpose(newWallet, 1) on attackerOnchainID but NEVER verified identityRegistry.identity(victim) == _investorOnchainID, allowing a rogue Agent to drain 1,000 real tokens into a completely unrelated ONCHAINID!
- **Pre-Exploit State:** `{"victim_stored_onchain_id": "0x82c839Fa4a41E158f613EC8A1A84Be3c816D370F", "attacker_onchain_id": "0x060cc26038E69D73552679103271eCA6E37D4CE6", "onchain_ids_match": false, "victim_balance_rwa": 1000.0, "attacker_new_wallet_balance_rwa": 0.0}`
- **Post-Exploit State:** `{"victim_balance_rwa": 0.0, "attacker_new_wallet_balance_rwa": 1000.0}`

#### Executed On-Chain Transaction Trace (`py-evm`)

| Step | Caller Role | Target Contract & Call | Tx Hash | Block | Gas Used | Status |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| `Tx1` | `agent (rogue operational agent)` | `Token.recoveryAddress(victim=0x6813Eb93.., attackerNewWallet=0xe1AB8145.., attackerOnchainID=0x060cc260..)` | `0xb8dfcd39fc1df28e...` | #28 | 141359 | **SUCCESS** |


## 5. CEGIS & AlphaRepair Infilling Automated Patch Certification

- **Repair Status:** **CEGIS_VERIFIED_REPAIRED**
- **Winning Strategy:** `[]`
- **Minimality Cost $C(y)$:** `None`
- **4-Gate Soundness Oracle:** `solc` Compiled = `True` | Z3 BMC Post-Patch = `UNSAT` (0 Unsat Core guards) | PyEVM Exploit Replay = `REVERTED` | Functional Regression = `5/5 PASSED`

```diff
--- a/contracts/token/Token.sol
+++ b/contracts/token/Token.sol
@@ -299,6 +299,10 @@
         address _newWallet,
         address _investorOnchainID
     ) external override onlyAgent returns (bool) {
+        require(
+            address(_tokenIdentityRegistry.identity(_lostWallet)) == _investorOnchainID,
+            "investor ONCHAINID does not match lost wallet"
+        );
         require(balanceOf(_lostWallet) != 0, "no tokens to recover");
         IIdentity _onchainID = IIdentity(_investorOnchainID);
         bytes32 _key = keccak256(abi.encode(_newWallet));
```

## 6. Authorization & Privilege Graph Visualization

```mermaid
flowchart LR
  classDef role fill:#1e3a8a,stroke:#93c5fd,color:#ffffff,font-weight:bold;
  classDef safeFunc fill:#065f46,stroke:#6ee7b7,color:#ffffff;
  classDef vulnFunc fill:#991b1b,stroke:#fca5a5,color:#ffffff,stroke-width:3px;
  ROLE_owner(["Role: owner"]):::role
  ROLE_agent(["Role: agent"]):::role
  ROLE_deployer(["Role: deployer"]):::role
  ROLE_bound_token(["Role: bound_token"]):::role
  ROLE_public(["Role: public"]):::role
  F_ModularCompliance_renounceOwnership["ModularCompliance.renounceOwnership()"]:::safeFunc
  ROLE_owner -->|can_invoke| F_ModularCompliance_renounceOwnership
  F_ModularCompliance_transferOwnership["ModularCompliance.transferOwnership()"]:::safeFunc
  ROLE_owner -->|can_invoke| F_ModularCompliance_transferOwnership
  F_ModularCompliance_transferOwnership -.->|grants_role| ROLE_owner
  F_ModularCompliance_init["ModularCompliance.init()"]:::vulnFunc
  ROLE_public -->|can_invoke| F_ModularCompliance_init
  F_ModularCompliance_init -.->|grants_role| ROLE_owner
  F_ModularCompliance_bindToken["ModularCompliance.bindToken()"]:::safeFunc
  ROLE_bound_token -->|can_invoke| F_ModularCompliance_bindToken
  ROLE_owner -->|can_invoke| F_ModularCompliance_bindToken
  F_ModularCompliance_bindToken -.->|grants_role| ROLE_bound_token
  F_ModularCompliance_unbindToken["ModularCompliance.unbindToken()"]:::safeFunc
  ROLE_bound_token -->|can_invoke| F_ModularCompliance_unbindToken
  ROLE_owner -->|can_invoke| F_ModularCompliance_unbindToken
  F_ModularCompliance_addModule["ModularCompliance.addModule()"]:::safeFunc
  ROLE_owner -->|can_invoke| F_ModularCompliance_addModule
  F_ModularCompliance_removeModule["ModularCompliance.removeModule()"]:::safeFunc
  ROLE_owner -->|can_invoke| F_ModularCompliance_removeModule
  F_ModularCompliance_transferred["ModularCompliance.transferred()"]:::safeFunc
  ROLE_bound_token -->|can_invoke| F_ModularCompliance_transferred
  F_ModularCompliance_created["ModularCompliance.created()"]:::safeFunc
  ROLE_bound_token -->|can_invoke| F_ModularCompliance_created
  F_ModularCompliance_destroyed["ModularCompliance.destroyed()"]:::safeFunc
  ROLE_bound_token -->|can_invoke| F_ModularCompliance_destroyed
  F_ModularCompliance_callModuleFunction["ModularCompliance.callModuleFunction()"]:::safeFunc
  ROLE_owner -->|can_invoke| F_ModularCompliance_callModuleFunction
  F_TREXFactory_renounceOwnership["TREXFactory.renounceOwnership()"]:::safeFunc
  ROLE_owner -->|can_invoke| F_TREXFactory_renounceOwnership
  F_TREXFactory_transferOwnership["TREXFactory.transferOwnership()"]:::safeFunc
  ROLE_owner -->|can_invoke| F_TREXFactory_transferOwnership
  F_TREXFactory_transferOwnership -.->|grants_role| ROLE_owner
  F_TREXFactory_deployTREXSuite["TREXFactory.deployTREXSuite()"]:::safeFunc
  ROLE_owner -->|can_invoke| F_TREXFactory_deployTREXSuite
  F_TREXFactory_recoverContractOwnership["TREXFactory.recoverContractOwnership()"]:::safeFunc
  ROLE_owner -->|can_invoke| F_TREXFactory_recoverContractOwnership
  F_TREXFactory_setImplementationAuthority["TREXFactory.setImplementationAuthority()"]:::safeFunc
  ROLE_owner -->|can_invoke| F_TREXFactory_setImplementationAuthority
  F_TREXFactory_setIdFactory["TREXFactory.setIdFactory()"]:::safeFunc
  ROLE_owner -->|can_invoke| F_TREXFactory_setIdFactory
  F_TREXGateway_addAgent["TREXGateway.addAgent()"]:::safeFunc
  ROLE_owner -->|can_invoke| F_TREXGateway_addAgent
  F_TREXGateway_addAgent -.->|grants_role| ROLE_agent
  F_TREXGateway_removeAgent["TREXGateway.removeAgent()"]:::safeFunc
  ROLE_owner -->|can_invoke| F_TREXGateway_removeAgent
  F_TREXGateway_renounceOwnership["TREXGateway.renounceOwnership()"]:::safeFunc
  ROLE_owner -->|can_invoke| F_TREXGateway_renounceOwnership
  F_TREXGateway_transferOwnership["TREXGateway.transferOwnership()"]:::safeFunc
  ROLE_owner -->|can_invoke| F_TREXGateway_transferOwnership
  F_TREXGateway_transferOwnership -.->|grants_role| ROLE_owner
  F_TREXGateway_setFactory["TREXGateway.setFactory()"]:::safeFunc
  ROLE_owner -->|can_invoke| F_TREXGateway_setFactory
  F_TREXGateway_setPublicDeploymentStatus["TREXGateway.setPublicDeploymentStatus()"]:::safeFunc
  ROLE_owner -->|can_invoke| F_TREXGateway_setPublicDeploymentStatus
  F_TREXGateway_transferFactoryOwnership["TREXGateway.transferFactoryOwnership()"]:::safeFunc
  ROLE_owner -->|can_invoke| F_TREXGateway_transferFactoryOwnership
  F_TREXGateway_enableDeploymentFee["TREXGateway.enableDeploymentFee()"]:::safeFunc
  ROLE_owner -->|can_invoke| F_TREXGateway_enableDeploymentFee
  F_TREXGateway_setDeploymentFee["TREXGateway.setDeploymentFee()"]:::safeFunc
  ROLE_owner -->|can_invoke| F_TREXGateway_setDeploymentFee
  F_TREXGateway_batchAddDeployer["TREXGateway.batchAddDeployer()"]:::safeFunc
  ROLE_agent -->|can_invoke| F_TREXGateway_batchAddDeployer
  ROLE_owner -->|can_invoke| F_TREXGateway_batchAddDeployer
  F_TREXGateway_batchAddDeployer -.->|grants_role| ROLE_deployer
  F_TREXGateway_addDeployer["TREXGateway.addDeployer()"]:::safeFunc
  ROLE_agent -->|can_invoke| F_TREXGateway_addDeployer
  ROLE_owner -->|can_invoke| F_TREXGateway_addDeployer
  F_TREXGateway_addDeployer -.->|grants_role| ROLE_deployer
  F_TREXGateway_batchRemoveDeployer["TREXGateway.batchRemoveDeployer()"]:::safeFunc
  ROLE_agent -->|can_invoke| F_TREXGateway_batchRemoveDeployer
  ROLE_owner -->|can_invoke| F_TREXGateway_batchRemoveDeployer
  F_TREXGateway_removeDeployer["TREXGateway.removeDeployer()"]:::safeFunc
  ROLE_agent -->|can_invoke| F_TREXGateway_removeDeployer
  ROLE_owner -->|can_invoke| F_TREXGateway_removeDeployer
  F_TREXGateway_batchApplyFeeDiscount["TREXGateway.batchApplyFeeDiscount()"]:::safeFunc
  ROLE_agent -->|can_invoke| F_TREXGateway_batchApplyFeeDiscount
  ROLE_owner -->|can_invoke| F_TREXGateway_batchApplyFeeDiscount
  F_TREXGateway_applyFeeDiscount["TREXGateway.applyFeeDiscount()"]:::safeFunc
  ROLE_agent -->|can_invoke| F_TREXGateway_applyFeeDiscount
  ROLE_owner -->|can_invoke| F_TREXGateway_applyFeeDiscount
  F_TREXGateway_batchDeployTREXSuite["TREXGateway.batchDeployTREXSuite()"]:::safeFunc
  ROLE_deployer -->|can_invoke| F_TREXGateway_batchDeployTREXSuite
  F_TREXGateway_deployTREXSuite["TREXGateway.deployTREXSuite()"]:::safeFunc
  ROLE_deployer -->|can_invoke| F_TREXGateway_deployTREXSuite
  F_TREXImplementationAuthority_renounceOwnership["TREXImplementationAuthority.renounceOwnership()"]:::safeFunc
  ROLE_owner -->|can_invoke| F_TREXImplementationAuthority_renounceOwnership
  F_TREXImplementationAuthority_transferOwnership["TREXImplementationAuthority.transferOwnership()"]:::safeFunc
  ROLE_owner -->|can_invoke| F_TREXImplementationAuthority_transferOwnership
  F_TREXImplementationAuthority_transferOwnership -.->|grants_role| ROLE_owner
  F_TREXImplementationAuthority_setTREXFactory["TREXImplementationAuthority.setTREXFactory()"]:::safeFunc
  ROLE_owner -->|can_invoke| F_TREXImplementationAuthority_setTREXFactory
  F_TREXImplementationAuthority_setIAFactory["TREXImplementationAuthority.setIAFactory()"]:::safeFunc
  ROLE_owner -->|can_invoke| F_TREXImplementationAuthority_setIAFactory
  F_TREXImplementationAuthority_addAndUseTREXVersion["TREXImplementationAuthority.addAndUseTREXVersion()"]:::safeFunc
  ROLE_owner -->|can_invoke| F_TREXImplementationAuthority_addAndUseTREXVersion
  F_TREXImplementationAuthority_fetchVersion["TREXImplementationAuthority.fetchVersion()"]:::safeFunc
  ROLE_public -->|can_invoke| F_TREXImplementationAuthority_fetchVersion
  F_TREXImplementationAuthority_changeImplementationAuthority["TREXImplementationAuthority.changeImplementationAuthority()"]:::safeFunc
  ROLE_owner -->|can_invoke| F_TREXImplementationAuthority_changeImplementationAuthority
  F_TREXImplementationAuthority_addTREXVersion["TREXImplementationAuthority.addTREXVersion()"]:::safeFunc
  ROLE_owner -->|can_invoke| F_TREXImplementationAuthority_addTREXVersion
  F_TREXImplementationAuthority_useTREXVersion["TREXImplementationAuthority.useTREXVersion()"]:::safeFunc
  ROLE_owner -->|can_invoke| F_TREXImplementationAuthority_useTREXVersion
  F_ClaimTopicsRegistry_renounceOwnership["ClaimTopicsRegistry.renounceOwnership()"]:::safeFunc
  ROLE_owner -->|can_invoke| F_ClaimTopicsRegistry_renounceOwnership
  F_ClaimTopicsRegistry_transferOwnership["ClaimTopicsRegistry.transferOwnership()"]:::safeFunc
  ROLE_owner -->|can_invoke| F_ClaimTopicsRegistry_transferOwnership
  F_ClaimTopicsRegistry_transferOwnership -.->|grants_role| ROLE_owner
  F_ClaimTopicsRegistry_init["ClaimTopicsRegistry.init()"]:::vulnFunc
  ROLE_public -->|can_invoke| F_ClaimTopicsRegistry_init
  F_ClaimTopicsRegistry_init -.->|grants_role| ROLE_owner
  F_ClaimTopicsRegistry_addClaimTopic["ClaimTopicsRegistry.addClaimTopic()"]:::safeFunc
  ROLE_owner -->|can_invoke| F_ClaimTopicsRegistry_addClaimTopic
  F_ClaimTopicsRegistry_removeClaimTopic["ClaimTopicsRegistry.removeClaimTopic()"]:::safeFunc
  ROLE_owner -->|can_invoke| F_ClaimTopicsRegistry_removeClaimTopic
  F_IdentityRegistry_addAgent["IdentityRegistry.addAgent()"]:::safeFunc
  ROLE_owner -->|can_invoke| F_IdentityRegistry_addAgent
  F_IdentityRegistry_addAgent -.->|grants_role| ROLE_agent
  F_IdentityRegistry_removeAgent["IdentityRegistry.removeAgent()"]:::safeFunc
  ROLE_owner -->|can_invoke| F_IdentityRegistry_removeAgent
  F_IdentityRegistry_renounceOwnership["IdentityRegistry.renounceOwnership()"]:::safeFunc
  ROLE_owner -->|can_invoke| F_IdentityRegistry_renounceOwnership
  F_IdentityRegistry_transferOwnership["IdentityRegistry.transferOwnership()"]:::safeFunc
  ROLE_owner -->|can_invoke| F_IdentityRegistry_transferOwnership
  F_IdentityRegistry_transferOwnership -.->|grants_role| ROLE_owner
  F_IdentityRegistry_init["IdentityRegistry.init()"]:::vulnFunc
  ROLE_public -->|can_invoke| F_IdentityRegistry_init
  F_IdentityRegistry_init -.->|grants_role| ROLE_owner
  F_IdentityRegistry_batchRegisterIdentity["IdentityRegistry.batchRegisterIdentity()"]:::safeFunc
  ROLE_agent -->|can_invoke| F_IdentityRegistry_batchRegisterIdentity
  F_IdentityRegistry_updateIdentity["IdentityRegistry.updateIdentity()"]:::safeFunc
  ROLE_agent -->|can_invoke| F_IdentityRegistry_updateIdentity
  F_IdentityRegistry_updateCountry["IdentityRegistry.updateCountry()"]:::safeFunc
  ROLE_agent -->|can_invoke| F_IdentityRegistry_updateCountry
  F_IdentityRegistry_deleteIdentity["IdentityRegistry.deleteIdentity()"]:::safeFunc
  ROLE_agent -->|can_invoke| F_IdentityRegistry_deleteIdentity
  F_IdentityRegistry_setIdentityRegistryStorage["IdentityRegistry.setIdentityRegistryStorage()"]:::safeFunc
  ROLE_owner -->|can_invoke| F_IdentityRegistry_setIdentityRegistryStorage
  F_IdentityRegistry_setClaimTopicsRegistry["IdentityRegistry.setClaimTopicsRegistry()"]:::safeFunc
  ROLE_owner -->|can_invoke| F_IdentityRegistry_setClaimTopicsRegistry
  F_IdentityRegistry_setTrustedIssuersRegistry["IdentityRegistry.setTrustedIssuersRegistry()"]:::safeFunc
  ROLE_owner -->|can_invoke| F_IdentityRegistry_setTrustedIssuersRegistry
  F_IdentityRegistry_registerIdentity["IdentityRegistry.registerIdentity()"]:::safeFunc
  ROLE_agent -->|can_invoke| F_IdentityRegistry_registerIdentity
  F_IdentityRegistryStorage_addAgent["IdentityRegistryStorage.addAgent()"]:::safeFunc
  ROLE_owner -->|can_invoke| F_IdentityRegistryStorage_addAgent
  F_IdentityRegistryStorage_addAgent -.->|grants_role| ROLE_agent
  F_IdentityRegistryStorage_removeAgent["IdentityRegistryStorage.removeAgent()"]:::safeFunc
  ROLE_owner -->|can_invoke| F_IdentityRegistryStorage_removeAgent
  F_IdentityRegistryStorage_renounceOwnership["IdentityRegistryStorage.renounceOwnership()"]:::safeFunc
  ROLE_owner -->|can_invoke| F_IdentityRegistryStorage_renounceOwnership
  F_IdentityRegistryStorage_transferOwnership["IdentityRegistryStorage.transferOwnership()"]:::safeFunc
  ROLE_owner -->|can_invoke| F_IdentityRegistryStorage_transferOwnership
  F_IdentityRegistryStorage_transferOwnership -.->|grants_role| ROLE_owner
  F_IdentityRegistryStorage_init["IdentityRegistryStorage.init()"]:::vulnFunc
  ROLE_public -->|can_invoke| F_IdentityRegistryStorage_init
  F_IdentityRegistryStorage_init -.->|grants_role| ROLE_owner
  F_IdentityRegistryStorage_addIdentityToStorage["IdentityRegistryStorage.addIdentityToStorage()"]:::safeFunc
  ROLE_agent -->|can_invoke| F_IdentityRegistryStorage_addIdentityToStorage
  F_IdentityRegistryStorage_modifyStoredIdentity["IdentityRegistryStorage.modifyStoredIdentity()"]:::safeFunc
  ROLE_agent -->|can_invoke| F_IdentityRegistryStorage_modifyStoredIdentity
  F_IdentityRegistryStorage_modifyStoredInvestorCountry["IdentityRegistryStorage.modifyStoredInvestorCountry()"]:::safeFunc
  ROLE_agent -->|can_invoke| F_IdentityRegistryStorage_modifyStoredInvestorCountry
  F_IdentityRegistryStorage_removeIdentityFromStorage["IdentityRegistryStorage.removeIdentityFromStorage()"]:::safeFunc
  ROLE_agent -->|can_invoke| F_IdentityRegistryStorage_removeIdentityFromStorage
  F_IdentityRegistryStorage_bindIdentityRegistry["IdentityRegistryStorage.bindIdentityRegistry()"]:::safeFunc
  ROLE_owner -->|can_invoke| F_IdentityRegistryStorage_bindIdentityRegistry
  F_IdentityRegistryStorage_bindIdentityRegistry -.->|grants_role| ROLE_agent
  F_IdentityRegistryStorage_unbindIdentityRegistry["IdentityRegistryStorage.unbindIdentityRegistry()"]:::safeFunc
  ROLE_owner -->|can_invoke| F_IdentityRegistryStorage_unbindIdentityRegistry
  F_TrustedIssuersRegistry_renounceOwnership["TrustedIssuersRegistry.renounceOwnership()"]:::safeFunc
  ROLE_owner -->|can_invoke| F_TrustedIssuersRegistry_renounceOwnership
  F_TrustedIssuersRegistry_transferOwnership["TrustedIssuersRegistry.transferOwnership()"]:::safeFunc
  ROLE_owner -->|can_invoke| F_TrustedIssuersRegistry_transferOwnership
  F_TrustedIssuersRegistry_transferOwnership -.->|grants_role| ROLE_owner
  F_TrustedIssuersRegistry_init["TrustedIssuersRegistry.init()"]:::vulnFunc
  ROLE_public -->|can_invoke| F_TrustedIssuersRegistry_init
  F_TrustedIssuersRegistry_init -.->|grants_role| ROLE_owner
  F_TrustedIssuersRegistry_addTrustedIssuer["TrustedIssuersRegistry.addTrustedIssuer()"]:::safeFunc
  ROLE_owner -->|can_invoke| F_TrustedIssuersRegistry_addTrustedIssuer
  F_TrustedIssuersRegistry_removeTrustedIssuer["TrustedIssuersRegistry.removeTrustedIssuer()"]:::safeFunc
  ROLE_owner -->|can_invoke| F_TrustedIssuersRegistry_removeTrustedIssuer
  F_TrustedIssuersRegistry_updateIssuerClaimTopics["TrustedIssuersRegistry.updateIssuerClaimTopics()"]:::safeFunc
  ROLE_owner -->|can_invoke| F_TrustedIssuersRegistry_updateIssuerClaimTopics
  F_Token_addAgent["Token.addAgent()"]:::safeFunc
  ROLE_owner -->|can_invoke| F_Token_addAgent
  F_Token_addAgent -.->|grants_role| ROLE_agent
  F_Token_removeAgent["Token.removeAgent()"]:::safeFunc
  ROLE_owner -->|can_invoke| F_Token_removeAgent
  F_Token_renounceOwnership["Token.renounceOwnership()"]:::safeFunc
  ROLE_owner -->|can_invoke| F_Token_renounceOwnership
  F_Token_transferOwnership["Token.transferOwnership()"]:::safeFunc
  ROLE_owner -->|can_invoke| F_Token_transferOwnership
  F_Token_transferOwnership -.->|grants_role| ROLE_owner
  F_Token_init["Token.init()"]:::vulnFunc
  ROLE_public -->|can_invoke| F_Token_init
  F_Token_init -.->|grants_role| ROLE_owner
  F_Token_approve["Token.approve()"]:::safeFunc
  ROLE_public -->|can_invoke| F_Token_approve
  F_Token_increaseAllowance["Token.increaseAllowance()"]:::safeFunc
  ROLE_public -->|can_invoke| F_Token_increaseAllowance
  F_Token_decreaseAllowance["Token.decreaseAllowance()"]:::safeFunc
  ROLE_public -->|can_invoke| F_Token_decreaseAllowance
  F_Token_setName["Token.setName()"]:::safeFunc
  ROLE_owner -->|can_invoke| F_Token_setName
  F_Token_setSymbol["Token.setSymbol()"]:::safeFunc
  ROLE_owner -->|can_invoke| F_Token_setSymbol
  F_Token_setOnchainID["Token.setOnchainID()"]:::safeFunc
  ROLE_owner -->|can_invoke| F_Token_setOnchainID
  F_Token_pause["Token.pause()"]:::safeFunc
  ROLE_agent -->|can_invoke| F_Token_pause
  F_Token_unpause["Token.unpause()"]:::safeFunc
  ROLE_agent -->|can_invoke| F_Token_unpause
  F_Token_batchTransfer["Token.batchTransfer()"]:::safeFunc
  ROLE_public -->|can_invoke| F_Token_batchTransfer
  F_Token_transferFrom["Token.transferFrom()"]:::safeFunc
  ROLE_public -->|can_invoke| F_Token_transferFrom
  F_Token_batchForcedTransfer["Token.batchForcedTransfer()"]:::safeFunc
  ROLE_agent -->|can_invoke| F_Token_batchForcedTransfer
  F_Token_batchMint["Token.batchMint()"]:::safeFunc
  ROLE_agent -->|can_invoke| F_Token_batchMint
  F_Token_batchBurn["Token.batchBurn()"]:::safeFunc
  ROLE_agent -->|can_invoke| F_Token_batchBurn
  F_Token_batchSetAddressFrozen["Token.batchSetAddressFrozen()"]:::safeFunc
  ROLE_agent -->|can_invoke| F_Token_batchSetAddressFrozen
  F_Token_batchFreezePartialTokens["Token.batchFreezePartialTokens()"]:::safeFunc
  ROLE_agent -->|can_invoke| F_Token_batchFreezePartialTokens
  F_Token_batchUnfreezePartialTokens["Token.batchUnfreezePartialTokens()"]:::safeFunc
  ROLE_agent -->|can_invoke| F_Token_batchUnfreezePartialTokens
  F_Token_recoveryAddress["Token.recoveryAddress()"]:::vulnFunc
  ROLE_agent -->|can_invoke| F_Token_recoveryAddress
  F_Token_transfer["Token.transfer()"]:::safeFunc
  ROLE_public -->|can_invoke| F_Token_transfer
  F_Token_forcedTransfer["Token.forcedTransfer()"]:::safeFunc
  ROLE_agent -->|can_invoke| F_Token_forcedTransfer
  F_Token_mint["Token.mint()"]:::safeFunc
  ROLE_agent -->|can_invoke| F_Token_mint
  F_Token_burn["Token.burn()"]:::safeFunc
  ROLE_agent -->|can_invoke| F_Token_burn
  F_Token_setAddressFrozen["Token.setAddressFrozen()"]:::safeFunc
  ROLE_agent -->|can_invoke| F_Token_setAddressFrozen
  F_Token_freezePartialTokens["Token.freezePartialTokens()"]:::safeFunc
  ROLE_agent -->|can_invoke| F_Token_freezePartialTokens
  F_Token_unfreezePartialTokens["Token.unfreezePartialTokens()"]:::safeFunc
  ROLE_agent -->|can_invoke| F_Token_unfreezePartialTokens
  F_Token_setIdentityRegistry["Token.setIdentityRegistry()"]:::safeFunc
  ROLE_owner -->|can_invoke| F_Token_setIdentityRegistry
  F_Token_setCompliance["Token.setCompliance()"]:::safeFunc
  ROLE_owner -->|can_invoke| F_Token_setCompliance
```
