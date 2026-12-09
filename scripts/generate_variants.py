#!/usr/bin/env python3
"""
Generates the reproducible PrivilegeRWA benchmark of 12 seeded vulnerable ERC-3643 variants
across the three primary vulnerability classes, plus 3 benign evaluation controls.
"""
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
BASE_SOL = (ROOT / "contracts/erc3643/TREXSuite.sol").read_text()
VARIANTS_DIR = ROOT / "benchmark/variants"
VARIANTS_DIR.mkdir(parents=True, exist_ok=True)

VARIANTS_SPEC = [
    # Class 1: Unauthorized Agent Access (4 variants)
    {
        "variant_id": "V01_PublicForcedTransfer",
        "class": "unauthorized_agent_access",
        "is_vulnerable": True,
        "target_contract": "TREXToken",
        "target_function": "forcedTransfer",
        "vulnerability_type": "MISSING_ROLE_MODIFIER",
        "description": "TREXToken.forcedTransfer omits the onlyAgent modifier, allowing any unprivileged user to forcefully transfer RWA tokens between verified accounts.",
        "attack_path": ["public -> TREXToken.forcedTransfer(_from, _to, _amount)"],
        "replacements": [
            (
                "    function forcedTransfer(\n        address _from,\n        address _to,\n        uint256 _amount\n    ) public onlyAgent returns (bool) {",
                "    function forcedTransfer(\n        address _from,\n        address _to,\n        uint256 _amount\n    ) public returns (bool) {"
            )
        ]
    },
    {
        "variant_id": "V02_UnprotectedAddAgent",
        "class": "unauthorized_agent_access",
        "is_vulnerable": True,
        "target_contract": "TREXToken",
        "target_function": "addAgent",
        "vulnerability_type": "MULTI_TX_PRIVILEGE_ESCALATION",
        "description": "AgentRole.addAgent omits the onlyOwner modifier, allowing an arbitrary attacker to grant themselves the Agent role in Tx1 and execute forcedTransfer/mint/recoveryAddress in Tx2.",
        "attack_path": [
            "Tx1: public -> TREXToken.addAgent(attacker)",
            "Tx2: attacker (as agent) -> TREXToken.forcedTransfer(victim, attacker, balance)"
        ],
        "replacements": [
            (
                "    function addAgent(address _agent) public virtual onlyOwner {",
                "    function addAgent(address _agent) public virtual {"
            )
        ]
    },
    {
        "variant_id": "V03_WeakFreezeAuth",
        "class": "unauthorized_agent_access",
        "is_vulnerable": True,
        "target_contract": "TREXToken",
        "target_function": "setAddressFrozen",
        "vulnerability_type": "MISSING_ROLE_MODIFIER",
        "description": "TREXToken.setAddressFrozen omits the onlyAgent modifier, allowing any caller to freeze or unfreeze arbitrary investor wallets.",
        "attack_path": ["public -> TREXToken.setAddressFrozen(victim, true)"],
        "replacements": [
            (
                "    function setAddressFrozen(address _userAddress, bool _freeze) public onlyAgent {",
                "    function setAddressFrozen(address _userAddress, bool _freeze) public {"
            )
        ]
    },
    {
        "variant_id": "V04_UnprotectedMint",
        "class": "unauthorized_agent_access",
        "is_vulnerable": True,
        "target_contract": "TREXToken",
        "target_function": "mint",
        "vulnerability_type": "MISSING_ROLE_MODIFIER",
        "description": "TREXToken.mint omits the onlyAgent modifier, enabling unprivileged callers with a verified identity to mint unbacked RWA tokens.",
        "attack_path": ["public -> TREXToken.mint(attacker, amount)"],
        "replacements": [
            (
                "    function mint(address _to, uint256 _amount) public onlyAgent {",
                "    function mint(address _to, uint256 _amount) public {"
            )
        ]
    },

    # Class 2: Unsafe Registry / Configuration Changes (4 variants)
    {
        "variant_id": "V05_AgentCanSetIdentityRegistry",
        "class": "unsafe_registry_configuration",
        "is_vulnerable": True,
        "target_contract": "TREXToken",
        "target_function": "setIdentityRegistry",
        "vulnerability_type": "ROLE_CONFUSION_ESCALATION",
        "description": "TREXToken.setIdentityRegistry is guarded by onlyAgent instead of onlyOwner. A compromised or rogue operational Agent can swap out the IdentityRegistry to bypass KYC checks on mint and forcedTransfer.",
        "attack_path": [
            "Tx1: agent -> TREXToken.setIdentityRegistry(maliciousRegistry)",
            "Tx2: agent -> TREXToken.forcedTransfer(victim, unverifiedAttackerWallet, balance)"
        ],
        "replacements": [
            (
                "    function setIdentityRegistry(address _identityRegistry) external onlyOwner {",
                "    function setIdentityRegistry(address _identityRegistry) external onlyAgent {"
            )
        ]
    },
    {
        "variant_id": "V06_UnprotectedSetCompliance",
        "class": "unsafe_registry_configuration",
        "is_vulnerable": True,
        "target_contract": "TREXToken",
        "target_function": "setCompliance",
        "vulnerability_type": "MULTI_TX_REGISTRY_HIJACK",
        "description": "TREXToken.setCompliance omits onlyOwner, permitting any caller to replace the ModularCompliance contract and bypass transfer/holding limits.",
        "attack_path": [
            "Tx1: public -> TREXToken.setCompliance(permissiveCompliance)",
            "Tx2: public -> TREXToken.transfer(recipient, amountExceedingCap)"
        ],
        "replacements": [
            (
                "    function setCompliance(address _compliance) external onlyOwner {",
                "    function setCompliance(address _compliance) external {"
            )
        ]
    },
    {
        "variant_id": "V07_UnprotectedBindIdentityRegistry",
        "class": "unsafe_registry_configuration",
        "is_vulnerable": True,
        "target_contract": "IdentityRegistryStorage",
        "target_function": "bindIdentityRegistry",
        "vulnerability_type": "MULTI_TX_STORAGE_CORRUPTION",
        "description": "IdentityRegistryStorage.bindIdentityRegistry omits onlyOwner. An attacker can bind their own address as an IdentityRegistry in Tx1 and directly overwrite investor ONCHAINID records in Tx2.",
        "attack_path": [
            "Tx1: public -> IdentityRegistryStorage.bindIdentityRegistry(attacker)",
            "Tx2: attacker -> IdentityRegistryStorage.modifyStoredIdentity(victim, attackerOnchainID)"
        ],
        "replacements": [
            (
                "    function bindIdentityRegistry(address _identityRegistry) external onlyOwner {",
                "    function bindIdentityRegistry(address _identityRegistry) external {"
            )
        ]
    },
    {
        "variant_id": "V08_UnprotectedAddTrustedIssuer",
        "class": "unsafe_registry_configuration",
        "is_vulnerable": True,
        "target_contract": "TrustedIssuersRegistry",
        "target_function": "addTrustedIssuer",
        "vulnerability_type": "MISSING_ROLE_MODIFIER",
        "description": "TrustedIssuersRegistry.addTrustedIssuer omits onlyOwner, allowing any address to register itself as a trusted KYC claim issuer.",
        "attack_path": ["public -> TrustedIssuersRegistry.addTrustedIssuer(attackerIssuer, [1])"],
        "replacements": [
            (
                "    function addTrustedIssuer(address _trustedIssuer, uint256[] calldata _claimTopics) external onlyOwner {",
                "    function addTrustedIssuer(address _trustedIssuer, uint256[] calldata _claimTopics) external {"
            )
        ]
    },

    # Class 3: Wallet-Recovery Authorization Errors (4 variants)
    {
        "variant_id": "V09_PublicRecoveryAddress",
        "class": "wallet_recovery_authorization_error",
        "is_vulnerable": True,
        "target_contract": "TREXToken",
        "target_function": "recoveryAddress",
        "vulnerability_type": "MISSING_ROLE_MODIFIER",
        "description": "TREXToken.recoveryAddress omits onlyAgent, allowing an unprivileged caller to trigger wallet recovery.",
        "attack_path": ["public -> TREXToken.recoveryAddress(lostWallet, newWallet, investorOnchainID)"],
        "replacements": [
            (
                "    function recoveryAddress(\n        address _lostWallet,\n        address _newWallet,\n        address _investorOnchainID\n    ) external onlyAgent returns (bool) {",
                "    function recoveryAddress(\n        address _lostWallet,\n        address _newWallet,\n        address _investorOnchainID\n    ) external returns (bool) {"
            )
        ]
    },
    {
        "variant_id": "V10_RecoveryMissingIdentityCheck",
        "class": "wallet_recovery_authorization_error",
        "is_vulnerable": True,
        "target_contract": "TREXToken",
        "target_function": "recoveryAddress",
        "vulnerability_type": "MISSING_IDENTITY_BINDING_CHECK",
        "description": "TREXToken.recoveryAddress omits the require(identityRegistry.identity(_lostWallet) == _investorOnchainID) verification check, allowing an Agent to seize any investor's wallet into an unrelated ONCHAINID.",
        "attack_path": ["agent -> TREXToken.recoveryAddress(victimWallet, attackerWallet, attackerOnchainID)"],
        "replacements": [
            (
                "        require(\n            identityRegistry.identity(_lostWallet) == _investorOnchainID,\n            \"TREXToken: investor ONCHAINID does not match lost wallet\"\n        );\n",
                "        // Vulnerability: missing identity binding verification check\n"
            )
        ]
    },
    {
        "variant_id": "V11_UnprotectedRegisterIdentity",
        "class": "wallet_recovery_authorization_error",
        "is_vulnerable": True,
        "target_contract": "IdentityRegistry",
        "target_function": "registerIdentity",
        "vulnerability_type": "MULTI_TX_RECOVERY_SPOOFING",
        "description": "IdentityRegistry.registerIdentity omits onlyAgent, enabling any unprivileged caller to register arbitrary addresses as verified KYC identities.",
        "attack_path": [
            "Tx1: public -> IdentityRegistry.registerIdentity(attackerWallet, victimOnchainID, 840)"
        ],
        "replacements": [
            (
                "    ) public onlyAgent {\n        identityStorage.addIdentityToStorage(_userAddress, _identity, _country);",
                "    ) public {\n        identityStorage.addIdentityToStorage(_userAddress, _identity, _country);"
            )
        ]
    },
    {
        "variant_id": "V12_UnprotectedModifyStoredIdentity",
        "class": "wallet_recovery_authorization_error",
        "is_vulnerable": True,
        "target_contract": "IdentityRegistryStorage",
        "target_function": "modifyStoredIdentity",
        "vulnerability_type": "MULTI_TX_RECOVERY_HIJACK",
        "description": "IdentityRegistryStorage.modifyStoredIdentity omits onlyBoundIdentityRegistry. An attacker can overwrite a victim's stored ONCHAINID in Tx1 so that recoveryAddress transfers the victim's balance to the attacker's wallet in Tx2.",
        "attack_path": [
            "Tx1: public -> IdentityRegistryStorage.modifyStoredIdentity(victimWallet, attackerOnchainID)",
            "Tx2: agent -> TREXToken.recoveryAddress(victimWallet, attackerNewWallet, attackerOnchainID)"
        ],
        "replacements": [
            (
                "    function modifyStoredIdentity(address _userAddress, address _identity) external onlyBoundIdentityRegistry {",
                "    function modifyStoredIdentity(address _userAddress, address _identity) external {"
            )
        ]
    },

    # Benign Evaluation Controls (3 controls to test False-Positive Rate <= 15%)
    {
        "variant_id": "C01_InlineRoleGuardsControl",
        "class": "benign_control",
        "is_vulnerable": False,
        "target_contract": "TREXToken",
        "target_function": "forcedTransfer",
        "vulnerability_type": "NONE_BENIGN_INLINE_GUARD",
        "description": "Benign control: replaces modifier syntax on forcedTransfer and setIdentityRegistry with explicit inline require(isAgent(msg.sender)) and require(msg.sender == owner()) checks. Tests whether the analyzer avoids false positives when modifiers are inlined.",
        "attack_path": [],
        "replacements": [
            (
                "    function setIdentityRegistry(address _identityRegistry) external onlyOwner {\n        require(_identityRegistry != address(0), \"TREXToken: invalid IdentityRegistry\");",
                "    function setIdentityRegistry(address _identityRegistry) external {\n        require(msg.sender == owner(), \"Ownable: caller is not the owner\");\n        require(_identityRegistry != address(0), \"TREXToken: invalid IdentityRegistry\");"
            ),
            (
                "    function forcedTransfer(\n        address _from,\n        address _to,\n        uint256 _amount\n    ) public onlyAgent returns (bool) {\n        require(_balances[_from] >= _amount, \"TREXToken: insufficient balance\");",
                "    function forcedTransfer(\n        address _from,\n        address _to,\n        uint256 _amount\n    ) public returns (bool) {\n        require(isAgent(msg.sender), \"AgentRole: caller does not have the Agent role\");\n        require(_balances[_from] >= _amount, \"TREXToken: insufficient balance\");"
            )
        ]
    },
    {
        "variant_id": "C02_OwnerEmergencyPauseControl",
        "class": "benign_control",
        "is_vulnerable": False,
        "target_contract": "TREXToken",
        "target_function": "pause",
        "vulnerability_type": "NONE_BENIGN_GOVERNANCE_OVERRIDE",
        "description": "Benign control: allows either Agent or contract Owner to call pause() via inline check require(isAgent(msg.sender) || msg.sender == owner()), which is explicitly permitted by governance policy POL-PAUSE-01.",
        "attack_path": [],
        "replacements": [
            (
                "    function pause() external onlyAgent {\n        paused = true;",
                "    function pause() external {\n        require(isAgent(msg.sender) || msg.sender == owner(), \"TREXToken: caller must be agent or owner\");\n        paused = true;"
            )
        ]
    },
    {
        "variant_id": "C03_StrictSuperAdminRegistryControl",
        "class": "benign_control",
        "is_vulnerable": False,
        "target_contract": "IdentityRegistry",
        "target_function": "registerIdentity",
        "vulnerability_type": "NONE_BENIGN_INLINE_AGENT_CHECK",
        "description": "Benign control: uses inline require(isAgent(msg.sender)) in IdentityRegistry.registerIdentity instead of onlyAgent modifier.",
        "attack_path": [],
        "replacements": [
            (
                "    function registerIdentity(\n        address _userAddress,\n        address _identity,\n        uint16 _country\n    ) public onlyAgent {\n        identityStorage.addIdentityToStorage(_userAddress, _identity, _country);",
                "    function registerIdentity(\n        address _userAddress,\n        address _identity,\n        uint16 _country\n    ) public {\n        require(isAgent(msg.sender), \"AgentRole: caller does not have the Agent role\");\n        identityStorage.addIdentityToStorage(_userAddress, _identity, _country);"
            )
        ]
    }
]

def main():
    manifest = []
    for spec in VARIANTS_SPEC:
        code = BASE_SOL
        for old, new in spec["replacements"]:
            assert old in code, f"Replacement target not found for {spec['variant_id']}"
            code = code.replace(old, new, 1)

        out_file = VARIANTS_DIR / f"{spec['variant_id']}.sol"
        out_file.write_text(code)
        manifest_entry = {k: v for k, v in spec.items() if k != "replacements"}
        manifest_entry["file"] = f"benchmark/variants/{spec['variant_id']}.sol"
        manifest.append(manifest_entry)

    manifest_path = ROOT / "benchmark/variants_manifest.json"
    manifest_path.write_text(json.dumps(manifest, indent=2))
    print(f"Generated {len(manifest)} variants in {VARIANTS_DIR} and wrote {manifest_path}")

if __name__ == "__main__":
    main()
