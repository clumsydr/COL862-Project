#!/usr/bin/env python3
"""
Part B Generator: Builds 5 reproducible multi-file production variants directly on top of
the official ERC-3643 (T-REX) v4.1.3 standard (`contracts/erc3643_official/`), without
modifying the pinned upstream implementation.
Each variant copies only the official `contracts/` tree into its isolated overlay folder
(reusing the shared `contracts/erc3643_official/vendor/` libraries via remappings) and
applies a surgical production vulnerability mutation.
"""
import json
import shutil
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
OFFICIAL_DIR = ROOT / "contracts/erc3643_official"
OUT_DIR = ROOT / "benchmark/official_variants"

OFFICIAL_VARIANTS = [
    {
        "variant_id": "O01_OfficialUnprotectedAddAgent",
        "class": "unauthorized_agent_access",
        "target_contract": "Token",
        "target_function": "addAgent",
        "mutated_rel_file": "contracts/roles/AgentRoleUpgradeable.sol",
        "vulnerability_type": "MULTI_TX_PRIVILEGE_ESCALATION",
        "description": "Official ERC-3643 v4.1.3 AgentRoleUpgradeable.addAgent omits onlyOwner, enabling any unprivileged caller to self-grant Agent on Token/IdentityRegistry/IdentityRegistryStorage in Tx1 and execute forcedTransfer in Tx2.",
        "replacements": [
            (
                "    function addAgent(address _agent) public onlyOwner {",
                "    function addAgent(address _agent) public {",
            )
        ],
    },
    {
        "variant_id": "O02_OfficialAgentSetIdentityRegistry",
        "class": "unsafe_registry_configuration",
        "target_contract": "Token",
        "target_function": "setIdentityRegistry",
        "mutated_rel_file": "contracts/token/Token.sol",
        "vulnerability_type": "ROLE_CONFUSION_ESCALATION",
        "description": "Official ERC-3643 v4.1.3 Token.setIdentityRegistry is weakened from onlyOwner to custom modifier onlyOwnerOrAgent, letting a rogue operational Agent swap out _tokenIdentityRegistry and force-transfer tokens to a non-KYC wallet.",
        "replacements": [
            (
                "    modifier whenPaused() {\n        require(_tokenPaused, \"Pausable: not paused\");\n        _;\n    }",
                "    modifier whenPaused() {\n        require(_tokenPaused, \"Pausable: not paused\");\n        _;\n    }\n\n    modifier onlyOwnerOrAgent() {\n        require(msg.sender == owner() || isAgent(msg.sender), \"Token: caller not owner or agent\");\n        _;\n    }",
            ),
            (
                "    function setIdentityRegistry(address _identityRegistry) public override onlyOwner {",
                "    function setIdentityRegistry(address _identityRegistry) public override onlyOwnerOrAgent {",
            ),
        ],
    },
    {
        "variant_id": "O03_OfficialUnprotectedModifyStoredIdentity",
        "class": "wallet_recovery_authorization_error",
        "target_contract": "IdentityRegistryStorage",
        "target_function": "modifyStoredIdentity",
        "mutated_rel_file": "contracts/registry/implementation/IdentityRegistryStorage.sol",
        "vulnerability_type": "MULTI_TX_RECOVERY_HIJACK",
        "description": "Official ERC-3643 v4.1.3 IdentityRegistryStorage.modifyStoredIdentity omits onlyAgent, allowing any external attacker to overwrite a victim's stored ONCHAINID contract in storage.",
        "replacements": [
            (
                "    function modifyStoredIdentity(address _userAddress, IIdentity _identity) external override onlyAgent {",
                "    function modifyStoredIdentity(address _userAddress, IIdentity _identity) external override {",
            )
        ],
    },
    {
        "variant_id": "O04_OfficialUnprotectedUseTREXVersion",
        "class": "proxy_upgrade_takeover",
        "target_contract": "TREXImplementationAuthority",
        "target_function": "useTREXVersion",
        "mutated_rel_file": "contracts/proxy/authority/TREXImplementationAuthority.sol",
        "vulnerability_type": "PROXY_IMPLEMENTATION_TAKEOVER",
        "description": "Official ERC-3643 v4.1.3 TREXImplementationAuthority.useTREXVersion omits onlyOwner, enabling any unprivileged caller to switch the active proxy implementation version across the entire T-REX suite.",
        "replacements": [
            (
                "    function useTREXVersion(Version calldata _version) public override onlyOwner {",
                "    function useTREXVersion(Version calldata _version) public override {",
            )
        ],
    },
    {
        "variant_id": "O05_OfficialUnprotectedAddDeployer",
        "class": "gateway_inline_guard_omission",
        "target_contract": "TREXGateway",
        "target_function": "addDeployer",
        "mutated_rel_file": "contracts/factory/TREXGateway.sol",
        "vulnerability_type": "MISSING_INLINE_CUSTOM_ERROR_GUARD",
        "description": "Official ERC-3643 v4.1.3 TREXGateway.addDeployer omits the Solidity 0.8 custom-error inline guard `if(!isAgent(msg.sender) && msg.sender != owner()) revert OnlyAdminCall();`, allowing anyone to self-register as an institutional suite deployer.",
        "replacements": [
            (
                "    function addDeployer(address deployer) external override {\n        if(!isAgent(msg.sender) && msg.sender != owner()) {\n            revert OnlyAdminCall();\n        }",
                "    function addDeployer(address deployer) external override {\n        // Vulnerability: missing OnlyAdminCall() inline admin guard",
            )
        ],
    },
]


def main() -> None:
    if OUT_DIR.exists():
        shutil.rmtree(OUT_DIR)
    OUT_DIR.mkdir(parents=True, exist_ok=True)

    manifest = []
    for spec in OFFICIAL_VARIANTS:
        vdir = OUT_DIR / spec["variant_id"]
        shutil.copytree(OFFICIAL_DIR / "contracts", vdir / "contracts")
        shutil.copy2(
            OFFICIAL_DIR / "OfficialERC3643Suite.sol",
            vdir / f"{spec['variant_id']}.sol",
        )

        target_sol = vdir / spec["mutated_rel_file"]
        code = target_sol.read_text()
        for old, new in spec["replacements"]:
            assert old in code, f"Replacement target not found in {target_sol} for {spec['variant_id']}"
            code = code.replace(old, new, 1)
        target_sol.write_text(code)

        entry = {k: v for k, v in spec.items() if k != "replacements"}
        entry["is_vulnerable"] = True
        entry["file"] = f"benchmark/official_variants/{spec['variant_id']}/{spec['variant_id']}.sol"
        entry["mutated_file"] = f"benchmark/official_variants/{spec['variant_id']}/{spec['mutated_rel_file']}"
        manifest.append(entry)

    manifest_path = ROOT / "benchmark/official_variants_manifest.json"
    manifest_path.write_text(json.dumps(manifest, indent=2))
    print(f"Generated {len(manifest)} official ERC-3643 v4.1.3 variants in {OUT_DIR}")


if __name__ == "__main__":
    main()
