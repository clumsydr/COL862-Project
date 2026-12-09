// SPDX-License-Identifier: GPL-3.0
pragma solidity 0.8.17;

/**
 * @title OfficialERC3643Suite
 * @notice Unified multi-contract verification entrypoint importing the unmodified official
 *         ERC-3643 (T-REX) v4.1.3 production implementation (commit b6c5fabf86e733ede017fef754d59eeb8f80e3f4).
 */
import "./contracts/token/Token.sol";
import "./contracts/registry/implementation/ClaimTopicsRegistry.sol";
import "./contracts/registry/implementation/TrustedIssuersRegistry.sol";
import "./contracts/registry/implementation/IdentityRegistryStorage.sol";
import "./contracts/registry/implementation/IdentityRegistry.sol";
import "./contracts/compliance/modular/ModularCompliance.sol";
import "./contracts/proxy/authority/TREXImplementationAuthority.sol";
import "./contracts/factory/TREXFactory.sol";
import "./contracts/factory/TREXGateway.sol";
