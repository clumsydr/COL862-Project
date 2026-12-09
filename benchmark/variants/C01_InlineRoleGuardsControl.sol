// SPDX-License-Identifier: GPL-3.0
pragma solidity ^0.8.20;

/**
 * @title Ownable
 * @dev Standard ERC-3643 ownership management contract.
 */
contract Ownable {
    address private _owner;

    event OwnershipTransferred(address indexed previousOwner, address indexed newOwner);

    constructor() {
        _owner = msg.sender;
        emit OwnershipTransferred(address(0), msg.sender);
    }

    modifier onlyOwner() {
        require(msg.sender == _owner, "Ownable: caller is not the owner");
        _;
    }

    function owner() public view returns (address) {
        return _owner;
    }

    /**
     * @notice Transfers ownership of the contract to a new account (`newOwner`).
     * @dev Can only be called by the current owner.
     */
    function transferOwnership(address newOwner) public virtual onlyOwner {
        require(newOwner != address(0), "Ownable: new owner is the zero address");
        emit OwnershipTransferred(_owner, newOwner);
        _owner = newOwner;
    }
}

/**
 * @title AgentRole
 * @dev ERC-3643 Role management for privileged token and identity agents.
 */
contract AgentRole is Ownable {
    mapping(address => bool) private _agents;

    event AgentAdded(address indexed agent);
    event AgentRemoved(address indexed agent);

    modifier onlyAgent() {
        require(isAgent(msg.sender), "AgentRole: caller does not have the Agent role");
        _;
    }

    function isAgent(address _agent) public view returns (bool) {
        return _agents[_agent];
    }

    /**
     * @notice Grants the Agent role to an account.
     * @dev Can only be called by the contract Owner.
     */
    function addAgent(address _agent) public virtual onlyOwner {
        require(_agent != address(0), "AgentRole: invalid agent address");
        require(!_agents[_agent], "AgentRole: address is already an agent");
        _agents[_agent] = true;
        emit AgentAdded(_agent);
    }

    /**
     * @notice Revokes the Agent role from an account.
     * @dev Can only be called by the contract Owner.
     */
    function removeAgent(address _agent) public virtual onlyOwner {
        require(_agents[_agent], "AgentRole: address is not an agent");
        _agents[_agent] = false;
        emit AgentRemoved(_agent);
    }
}

/**
 * @title ClaimTopicsRegistry
 * @dev ERC-3643 registry managing required claim topics for token holders.
 */
contract ClaimTopicsRegistry is Ownable {
    uint256[] private _claimTopics;
    mapping(uint256 => bool) private _hasTopic;

    event ClaimTopicAdded(uint256 indexed claimTopic);
    event ClaimTopicRemoved(uint256 indexed claimTopic);

    /**
     * @notice Add a trusted claim topic required for investor verification.
     * @dev Only callable by the Owner of the ClaimTopicsRegistry.
     */
    function addClaimTopic(uint256 _claimTopic) external onlyOwner {
        require(!_hasTopic[_claimTopic], "ClaimTopicsRegistry: topic already exists");
        _claimTopics.push(_claimTopic);
        _hasTopic[_claimTopic] = true;
        emit ClaimTopicAdded(_claimTopic);
    }

    /**
     * @notice Remove a required claim topic from the registry.
     * @dev Only callable by the Owner of the ClaimTopicsRegistry.
     */
    function removeClaimTopic(uint256 _claimTopic) external onlyOwner {
        require(_hasTopic[_claimTopic], "ClaimTopicsRegistry: topic does not exist");
        _hasTopic[_claimTopic] = false;
        emit ClaimTopicRemoved(_claimTopic);
    }

    function getClaimTopics() external view returns (uint256[] memory) {
        return _claimTopics;
    }
}

/**
 * @title TrustedIssuersRegistry
 * @dev ERC-3643 registry storing trusted claim issuers and their allowed claim topics.
 */
contract TrustedIssuersRegistry is Ownable {
    mapping(address => bool) private _trustedIssuers;
    mapping(address => uint256[]) private _issuerClaimTopics;

    event TrustedIssuerAdded(address indexed trustedIssuer, uint256[] claimTopics);
    event TrustedIssuerRemoved(address indexed trustedIssuer);
    event ClaimTopicsUpdated(address indexed trustedIssuer, uint256[] claimTopics);

    /**
     * @notice Registers a new Trusted Issuer authorized to issue identity claims.
     * @dev Only callable by the Owner of the TrustedIssuersRegistry.
     */
    function addTrustedIssuer(address _trustedIssuer, uint256[] calldata _claimTopics) external onlyOwner {
        require(_trustedIssuer != address(0), "TrustedIssuersRegistry: invalid address");
        require(!_trustedIssuers[_trustedIssuer], "TrustedIssuersRegistry: already trusted");
        _trustedIssuers[_trustedIssuer] = true;
        _issuerClaimTopics[_trustedIssuer] = _claimTopics;
        emit TrustedIssuerAdded(_trustedIssuer, _claimTopics);
    }

    /**
     * @notice Removes a Trusted Issuer from the registry.
     * @dev Only callable by the Owner of the TrustedIssuersRegistry.
     */
    function removeTrustedIssuer(address _trustedIssuer) external onlyOwner {
        require(_trustedIssuers[_trustedIssuer], "TrustedIssuersRegistry: not trusted");
        _trustedIssuers[_trustedIssuer] = false;
        delete _issuerClaimTopics[_trustedIssuer];
        emit TrustedIssuerRemoved(_trustedIssuer);
    }

    /**
     * @notice Updates the claim topics a Trusted Issuer is allowed to sign.
     * @dev Only callable by the Owner of the TrustedIssuersRegistry.
     */
    function updateIssuerClaimTopics(address _trustedIssuer, uint256[] calldata _claimTopics) external onlyOwner {
        require(_trustedIssuers[_trustedIssuer], "TrustedIssuersRegistry: not trusted");
        _issuerClaimTopics[_trustedIssuer] = _claimTopics;
        emit ClaimTopicsUpdated(_trustedIssuer, _claimTopics);
    }

    function isTrustedIssuer(address _issuer) external view returns (bool) {
        return _trustedIssuers[_issuer];
    }
}

/**
 * @title IdentityRegistryStorage
 * @dev ERC-3643 persistent storage for investor ONCHAINID identities and countries.
 */
contract IdentityRegistryStorage is Ownable {
    mapping(address => address) private _identities;
    mapping(address => uint16) private _investorCountries;
    mapping(address => bool) private _boundIdentityRegistries;

    event IdentityStored(address indexed investorAddress, address indexed identity);
    event IdentityUnstored(address indexed investorAddress, address indexed identity);
    event IdentityModified(address indexed oldIdentity, address indexed newIdentity);
    event CountryModified(address indexed investorAddress, uint16 indexed country);
    event IdentityRegistryBound(address indexed identityRegistry);
    event IdentityRegistryUnbound(address indexed identityRegistry);

    modifier onlyBoundIdentityRegistry() {
        require(_boundIdentityRegistries[msg.sender], "IdentityRegistryStorage: caller is not a bound IdentityRegistry");
        _;
    }

    /**
     * @notice Authorizes an IdentityRegistry contract to mutate investor identity storage.
     * @dev Only callable by the Owner of IdentityRegistryStorage.
     */
    function bindIdentityRegistry(address _identityRegistry) external onlyOwner {
        require(_identityRegistry != address(0), "IdentityRegistryStorage: invalid registry");
        _boundIdentityRegistries[_identityRegistry] = true;
        emit IdentityRegistryBound(_identityRegistry);
    }

    /**
     * @notice Revokes an IdentityRegistry contract's permission to mutate storage.
     * @dev Only callable by the Owner of IdentityRegistryStorage.
     */
    function unbindIdentityRegistry(address _identityRegistry) external onlyOwner {
        require(_boundIdentityRegistries[_identityRegistry], "IdentityRegistryStorage: not bound");
        _boundIdentityRegistries[_identityRegistry] = false;
        emit IdentityRegistryUnbound(_identityRegistry);
    }

    /**
     * @notice Stores a new investor wallet-to-identity mapping in storage.
     * @dev Only callable by a bound IdentityRegistry contract.
     */
    function addIdentityToStorage(address _userAddress, address _identity, uint16 _country) external onlyBoundIdentityRegistry {
        require(_identities[_userAddress] == address(0), "IdentityRegistryStorage: already stored");
        _identities[_userAddress] = _identity;
        _investorCountries[_userAddress] = _country;
        emit IdentityStored(_userAddress, _identity);
    }

    /**
     * @notice Modifies an existing investor's ONCHAINID contract in storage.
     * @dev Only callable by a bound IdentityRegistry contract.
     */
    function modifyStoredIdentity(address _userAddress, address _identity) external onlyBoundIdentityRegistry {
        require(_identities[_userAddress] != address(0), "IdentityRegistryStorage: not stored");
        address oldIdentity = _identities[_userAddress];
        _identities[_userAddress] = _identity;
        emit IdentityModified(oldIdentity, _identity);
    }

    /**
     * @notice Removes an investor's identity record from storage.
     * @dev Only callable by a bound IdentityRegistry contract.
     */
    function removeIdentityFromStorage(address _userAddress) external onlyBoundIdentityRegistry {
        address oldIdentity = _identities[_userAddress];
        require(oldIdentity != address(0), "IdentityRegistryStorage: not stored");
        delete _identities[_userAddress];
        delete _investorCountries[_userAddress];
        emit IdentityUnstored(_userAddress, oldIdentity);
    }

    function storedIdentity(address _userAddress) external view returns (address) {
        return _identities[_userAddress];
    }

    function storedInvestorCountry(address _userAddress) external view returns (uint16) {
        return _investorCountries[_userAddress];
    }
}

/**
 * @title IdentityRegistry
 * @dev ERC-3643 IdentityRegistry managing KYC/AML verification for token holders.
 */
contract IdentityRegistry is AgentRole {
    IdentityRegistryStorage public identityStorage;
    TrustedIssuersRegistry public issuersRegistry;
    ClaimTopicsRegistry public topicsRegistry;

    event ClaimTopicsRegistrySet(address indexed claimTopicsRegistry);
    event IdentityStorageSet(address indexed identityStorage);
    event TrustedIssuersRegistrySet(address indexed trustedIssuersRegistry);
    event IdentityRegistered(address indexed investorAddress, address indexed identity);
    event IdentityRemoved(address indexed investorAddress, address indexed identity);
    event IdentityUpdated(address indexed oldIdentity, address indexed newIdentity);

    constructor(
        address _trustedIssuersRegistry,
        address _claimTopicsRegistry,
        address _identityStorage
    ) {
        issuersRegistry = TrustedIssuersRegistry(_trustedIssuersRegistry);
        topicsRegistry = ClaimTopicsRegistry(_claimTopicsRegistry);
        identityStorage = IdentityRegistryStorage(_identityStorage);
    }

    /**
     * @notice Replaces the underlying IdentityRegistryStorage reference.
     * @dev Critical administrative action: only callable by Owner.
     */
    function setIdentityRegistryStorage(address _identityRegistryStorage) external onlyOwner {
        require(_identityRegistryStorage != address(0), "IdentityRegistry: zero address");
        identityStorage = IdentityRegistryStorage(_identityRegistryStorage);
        emit IdentityStorageSet(_identityRegistryStorage);
    }

    /**
     * @notice Replaces the ClaimTopicsRegistry reference.
     * @dev Critical administrative action: only callable by Owner.
     */
    function setClaimTopicsRegistry(address _claimTopicsRegistry) external onlyOwner {
        require(_claimTopicsRegistry != address(0), "IdentityRegistry: zero address");
        topicsRegistry = ClaimTopicsRegistry(_claimTopicsRegistry);
        emit ClaimTopicsRegistrySet(_claimTopicsRegistry);
    }

    /**
     * @notice Replaces the TrustedIssuersRegistry reference.
     * @dev Critical administrative action: only callable by Owner.
     */
    function setTrustedIssuersRegistry(address _trustedIssuersRegistry) external onlyOwner {
        require(_trustedIssuersRegistry != address(0), "IdentityRegistry: zero address");
        issuersRegistry = TrustedIssuersRegistry(_trustedIssuersRegistry);
        emit TrustedIssuersRegistrySet(_trustedIssuersRegistry);
    }

    /**
     * @notice Registers an investor's wallet address, ONCHAINID, and jurisdiction country code.
     * @dev Restricted to authorized KYC Agents (onlyAgent).
     */
    function registerIdentity(
        address _userAddress,
        address _identity,
        uint16 _country
    ) public onlyAgent {
        identityStorage.addIdentityToStorage(_userAddress, _identity, _country);
        emit IdentityRegistered(_userAddress, _identity);
    }

    /**
     * @notice Updates the ONCHAINID contract linked to an existing investor wallet.
     * @dev Restricted to authorized KYC Agents (onlyAgent).
     */
    function updateIdentity(address _userAddress, address _identity) external onlyAgent {
        address oldIdentity = identityStorage.storedIdentity(_userAddress);
        identityStorage.modifyStoredIdentity(_userAddress, _identity);
        emit IdentityUpdated(oldIdentity, _identity);
    }

    /**
     * @notice Deletes an investor's identity registration, revoking their ability to receive tokens.
     * @dev Restricted to authorized KYC Agents (onlyAgent).
     */
    function deleteIdentity(address _userAddress) external onlyAgent {
        address oldIdentity = identityStorage.storedIdentity(_userAddress);
        identityStorage.removeIdentityFromStorage(_userAddress);
        emit IdentityRemoved(_userAddress, oldIdentity);
    }

    function isVerified(address _userAddress) public view returns (bool) {
        return identityStorage.storedIdentity(_userAddress) != address(0);
    }

    function identity(address _userAddress) public view returns (address) {
        return identityStorage.storedIdentity(_userAddress);
    }

    function investorCountry(address _userAddress) public view returns (uint16) {
        return identityStorage.storedInvestorCountry(_userAddress);
    }
}

/**
 * @title ModularCompliance
 * @dev ERC-3643 compliance engine enforcing transfer rules and supply limits.
 */
contract ModularCompliance is Ownable {
    address public tokenBound;
    mapping(address => bool) private _modules;
    uint256 public maxBalancePerHolder;

    event TokenBound(address _token);
    event TokenUnbound(address _token);
    event ModuleAdded(address indexed _module);
    event ModuleRemoved(address indexed _module);

    modifier onlyToken() {
        require(msg.sender == tokenBound, "ModularCompliance: caller is not the bound token");
        _;
    }

    /**
     * @notice Binds the compliance contract to a specific ERC-3643 token.
     * @dev Only callable by the compliance Owner.
     */
    function bindToken(address _token) external onlyOwner {
        require(_token != address(0), "ModularCompliance: invalid token");
        tokenBound = _token;
        emit TokenBound(_token);
    }

    /**
     * @notice Adds a compliance module that restricts token transfers.
     * @dev Only callable by the compliance Owner.
     */
    function addModule(address _module) external onlyOwner {
        require(_module != address(0), "ModularCompliance: invalid module");
        _modules[_module] = true;
        emit ModuleAdded(_module);
    }

    /**
     * @notice Removes an active compliance module.
     * @dev Only callable by the compliance Owner.
     */
    function removeModule(address _module) external onlyOwner {
        require(_modules[_module], "ModularCompliance: module not bound");
        _modules[_module] = false;
        emit ModuleRemoved(_module);
    }

    /**
     * @notice Sets the maximum token balance any single investor can hold.
     * @dev Only callable by the compliance Owner.
     */
    function setMaxBalance(uint256 _max) external onlyOwner {
        maxBalancePerHolder = _max;
    }

    function canTransfer(address /*_from*/, address /*_to*/, uint256 _value) external view returns (bool) {
        if (maxBalancePerHolder > 0 && _value > maxBalancePerHolder) {
            return false;
        }
        return true;
    }

    function transferred(address _from, address _to, uint256 _value) external onlyToken {}
    function created(address _to, uint256 _value) external onlyToken {}
    function destroyed(address _from, uint256 _value) external onlyToken {}
}

/**
 * @title TREXToken
 * @dev Reference ERC-3643 (T-REX) permissioned Real-World Asset (RWA) token.
 */
contract TREXToken is AgentRole {
    string public name;
    string public symbol;
    uint8 public decimals = 18;
    uint256 public totalSupply;
    bool public paused = false;

    mapping(address => uint256) private _balances;
    mapping(address => bool) private _frozen;
    mapping(address => uint256) private _frozenTokens;

    IdentityRegistry public identityRegistry;
    ModularCompliance public compliance;

    event Transfer(address indexed from, address indexed to, uint256 value);
    event IdentityRegistryAdded(address indexed _identityRegistry);
    event ComplianceAdded(address indexed _compliance);
    event RecoverySuccess(address indexed _lostWallet, address indexed _newWallet, address indexed _investorOnchainID);
    event AddressFrozen(address indexed _userAddress, bool indexed _isFrozen, address indexed _owner);
    event TokensFrozen(address indexed _userAddress, uint256 _amount);
    event TokensUnfrozen(address indexed _userAddress, uint256 _amount);
    event Paused(address _userAddress);
    event Unpaused(address _userAddress);

    modifier whenNotPaused() {
        require(!paused, "Pausable: paused");
        _;
    }

    constructor(
        address _identityRegistry,
        address _compliance,
        string memory _name,
        string memory _symbol
    ) {
        identityRegistry = IdentityRegistry(_identityRegistry);
        compliance = ModularCompliance(_compliance);
        name = _name;
        symbol = _symbol;
    }

    /**
     * @notice Updates the IdentityRegistry contract used to verify token holders.
     * @dev High-risk governance operation: must ONLY be callable by the Token Owner.
     */
    function setIdentityRegistry(address _identityRegistry) external {
        require(msg.sender == owner(), "Ownable: caller is not the owner");
        require(_identityRegistry != address(0), "TREXToken: invalid IdentityRegistry");
        identityRegistry = IdentityRegistry(_identityRegistry);
        emit IdentityRegistryAdded(_identityRegistry);
    }

    /**
     * @notice Updates the ModularCompliance contract enforcing transfer rules.
     * @dev High-risk governance operation: must ONLY be callable by the Token Owner.
     */
    function setCompliance(address _compliance) external onlyOwner {
        require(_compliance != address(0), "TREXToken: invalid Compliance");
        compliance = ModularCompliance(_compliance);
        emit ComplianceAdded(_compliance);
    }

    /**
     * @notice Pauses all standard investor token transfers.
     * @dev Restricted to authorized Token Agents (onlyAgent).
     */
    function pause() external onlyAgent {
        paused = true;
        emit Paused(msg.sender);
    }

    /**
     * @notice Unpauses standard investor token transfers.
     * @dev Restricted to authorized Token Agents (onlyAgent).
     */
    function unpause() external onlyAgent {
        paused = false;
        emit Unpaused(msg.sender);
    }

    /**
     * @notice Freezes or unfreezes an entire investor wallet address.
     * @dev Restricted to authorized Token Agents (onlyAgent).
     */
    function setAddressFrozen(address _userAddress, bool _freeze) public onlyAgent {
        _frozen[_userAddress] = _freeze;
        emit AddressFrozen(_userAddress, _freeze, msg.sender);
    }

    /**
     * @notice Freezes a partial amount of tokens in an investor's balance.
     * @dev Restricted to authorized Token Agents (onlyAgent).
     */
    function freezePartialTokens(address _userAddress, uint256 _amount) public onlyAgent {
        require(_balances[_userAddress] >= _frozenTokens[_userAddress] + _amount, "TREXToken: amount exceeds available balance");
        _frozenTokens[_userAddress] += _amount;
        emit TokensFrozen(_userAddress, _amount);
    }

    /**
     * @notice Unfreezes a partial amount of frozen tokens in an investor's balance.
     * @dev Restricted to authorized Token Agents (onlyAgent).
     */
    function unfreezePartialTokens(address _userAddress, uint256 _amount) public onlyAgent {
        require(_frozenTokens[_userAddress] >= _amount, "TREXToken: amount exceeds frozen tokens");
        _frozenTokens[_userAddress] -= _amount;
        emit TokensUnfrozen(_userAddress, _amount);
    }

    /**
     * @notice Forces a transfer of RWA tokens from `_from` to `_to` without `_from`'s signature.
     * @dev Critical asset-control capability: must ONLY be callable by an authorized Agent,
     *      and recipient `_to` must be a verified identity in the IdentityRegistry.
     */
    function forcedTransfer(
        address _from,
        address _to,
        uint256 _amount
    ) public returns (bool) {
        require(isAgent(msg.sender), "AgentRole: caller does not have the Agent role");
        require(_balances[_from] >= _amount, "TREXToken: insufficient balance");
        require(identityRegistry.isVerified(_to), "TREXToken: recipient is not verified");

        uint256 freeBalance = _balances[_from] - _frozenTokens[_from];
        if (_amount > freeBalance) {
            uint256 tokensToUnfreeze = _amount - freeBalance;
            _frozenTokens[_from] -= tokensToUnfreeze;
            emit TokensUnfrozen(_from, tokensToUnfreeze);
        }

        _balances[_from] -= _amount;
        _balances[_to] += _amount;
        compliance.transferred(_from, _to, _amount);
        emit Transfer(_from, _to, _amount);
        return true;
    }

    /**
     * @notice Mints new RWA tokens to a verified investor `_to`.
     * @dev Critical asset-control capability: must ONLY be callable by an authorized Agent,
     *      and `_to` must be verified in IdentityRegistry and pass Compliance checks.
     */
    function mint(address _to, uint256 _amount) public onlyAgent {
        require(identityRegistry.isVerified(_to), "TREXToken: Identity is not verified");
        require(compliance.canTransfer(address(0), _to, _amount), "TREXToken: Compliance not followed");

        totalSupply += _amount;
        _balances[_to] += _amount;
        compliance.created(_to, _amount);
        emit Transfer(address(0), _to, _amount);
    }

    /**
     * @notice Burns RWA tokens from an investor account `_userAddress`.
     * @dev Critical asset-control capability: must ONLY be callable by an authorized Agent.
     */
    function burn(address _userAddress, uint256 _amount) public onlyAgent {
        require(_balances[_userAddress] >= _amount, "TREXToken: burn amount exceeds balance");
        uint256 freeBalance = _balances[_userAddress] - _frozenTokens[_userAddress];
        if (_amount > freeBalance) {
            uint256 tokensToUnfreeze = _amount - freeBalance;
            _frozenTokens[_userAddress] -= tokensToUnfreeze;
            emit TokensUnfrozen(_userAddress, tokensToUnfreeze);
        }

        totalSupply -= _amount;
        _balances[_userAddress] -= _amount;
        compliance.destroyed(_userAddress, _amount);
        emit Transfer(_userAddress, address(0), _amount);
    }

    /**
     * @notice Recovers RWA tokens from a lost investor wallet to a new wallet owned by the same ONCHAINID.
     * @dev Critical asset-control capability: must ONLY be callable by an authorized Agent,
     *      and `_investorOnchainID` must match the stored identity of `_lostWallet`.
     */
    function recoveryAddress(
        address _lostWallet,
        address _newWallet,
        address _investorOnchainID
    ) external onlyAgent returns (bool) {
        require(_balances[_lostWallet] > 0, "TREXToken: no tokens to recover");
        require(_investorOnchainID != address(0), "TREXToken: invalid ONCHAINID");
        require(
            identityRegistry.identity(_lostWallet) == _investorOnchainID,
            "TREXToken: investor ONCHAINID does not match lost wallet"
        );

        uint16 country = identityRegistry.investorCountry(_lostWallet);
        identityRegistry.registerIdentity(_newWallet, _investorOnchainID, country);

        uint256 investorTokens = _balances[_lostWallet];
        uint256 frozenTokens = _frozenTokens[_lostWallet];

        if (frozenTokens > 0) {
            _frozenTokens[_lostWallet] = 0;
            _frozenTokens[_newWallet] = frozenTokens;
            emit TokensUnfrozen(_lostWallet, frozenTokens);
            emit TokensFrozen(_newWallet, frozenTokens);
        }
        _balances[_lostWallet] -= investorTokens;
        _balances[_newWallet] += investorTokens;
        compliance.transferred(_lostWallet, _newWallet, investorTokens);
        emit Transfer(_lostWallet, _newWallet, investorTokens);
        if (_frozen[_lostWallet]) {
            _frozen[_newWallet] = true;
            emit AddressFrozen(_newWallet, true, msg.sender);
        }

        identityRegistry.deleteIdentity(_lostWallet);
        emit RecoverySuccess(_lostWallet, _newWallet, _investorOnchainID);
        return true;
    }

    /**
     * @notice Standard investor transfer subject to pause, freeze, KYC verification, and compliance rules.
     */
    function transfer(address _to, uint256 _amount) public whenNotPaused returns (bool) {
        require(!_frozen[msg.sender] && !_frozen[_to], "TREXToken: wallet is frozen");
        require(_amount <= _balances[msg.sender] - _frozenTokens[msg.sender], "TREXToken: insufficient free balance");
        require(identityRegistry.isVerified(_to), "TREXToken: recipient is not verified");
        require(compliance.canTransfer(msg.sender, _to, _amount), "TREXToken: transfer not compliant");

        _balances[msg.sender] -= _amount;
        _balances[_to] += _amount;
        compliance.transferred(msg.sender, _to, _amount);
        emit Transfer(msg.sender, _to, _amount);
        return true;
    }

    function balanceOf(address _userAddress) external view returns (uint256) {
        return _balances[_userAddress];
    }

    function isFrozen(address _userAddress) external view returns (bool) {
        return _frozen[_userAddress];
    }

    function getFrozenTokens(address _userAddress) external view returns (uint256) {
        return _frozenTokens[_userAddress];
    }
}
