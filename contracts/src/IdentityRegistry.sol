// SPDX-License-Identifier: MIT
pragma solidity ^0.8.19;

import "./interfaces/IIdentityRegistry.sol";

/**
 * @title IdentityRegistry
 * @dev Implementation of the Identity Registry for ERC-8004 Trustless Agents
 * @notice Central registry for all agent identities with spam protection
 * @author ChaosChain Labs
 */
contract IdentityRegistry is IIdentityRegistry {
    // ============ Constants ============
    
    /// @dev Contract version for tracking implementation changes
    string public constant VERSION = "1.0.0";

    // ============ State Variables ============
    
    /// @dev Counter for agent IDs
    uint256 private _agentIdCounter;
    
    /// @dev Coin type for this registry (e.g., 60 for ETH)
    uint256 public immutable coinType;
    
    /// @dev Protected address key for text records
    string public protectedAddressKey;
    
    /// @dev Protected endpoint key for text records
    string public protectedEndpointKey;
    
    /// @dev Mapping from agent ID to ENS-compatible record
    mapping(uint256 => Record) private _records;
    
    /// @dev Mapping from endpoint to agent ID (for backward compatibility)
    mapping(string => uint256) private _endpointToAgentId;
    
    /// @dev Mapping from address to agent ID (for backward compatibility)
    mapping(address => uint256) private _addressToAgentId;

    // ============ Constructor ============
    
    constructor(
        uint256 _coinType,
        string memory _protectedAddressKey,
        string memory _protectedEndpointKey
    ) {
        // Start agent IDs from 1 (0 is reserved for "not found")
        _agentIdCounter = 1;
        coinType = _coinType;
        protectedAddressKey = _protectedAddressKey;
        protectedEndpointKey = _protectedEndpointKey;
    }

    // ============ Write Functions ============
    
    /**
     * @inheritdoc IIdentityRegistry
     */
    function newAgent(
        string calldata agentEndpoint,
        string calldata agentName,
        address agentAddress
    ) external returns (uint256 agentId) {
        // SECURITY: Only allow registration of own address to prevent impersonation
        if (msg.sender != agentAddress) {
            revert UnauthorizedRegistration();
        }
        
        // Validate inputs
        if (bytes(agentEndpoint).length == 0) {
            revert InvalidDomain();
        }
        if (bytes(agentName).length == 0) {
            revert InvalidDomain(); // Reuse InvalidDomain error for agent name validation
        }
        if (agentAddress == address(0)) {
            revert InvalidAddress();
        }
        
        // SECURITY: Normalize endpoint to lowercase to prevent case-variance bypass
        string memory normalizedEndpoint = _toLowercase(agentEndpoint);
        
        // Check for duplicates using normalized endpoint
        if (_endpointToAgentId[normalizedEndpoint] != 0) {
            revert DomainAlreadyRegistered();
        }
        if (_addressToAgentId[agentAddress] != 0) {
            revert AddressAlreadyRegistered();
        }
        
        // Assign new agent ID
        agentId = _agentIdCounter++;
        
        // Store ENS-compatible record
        Record storage record = _records[agentId];
        record.owner = agentAddress;
        record.name = agentName; // Store the full agent name
        
        // Set the default address record for the registry's coin type
        record.addressRecords[coinType] = abi.encodePacked(agentAddress);
        
        // Set the endpoint field
        record.endpoint = agentEndpoint;
        
        // Set the addr address record
        record.addr = agentAddress;
        
        // Create lookup mappings using normalized endpoint (for backward compatibility)
        _endpointToAgentId[normalizedEndpoint] = agentId;
        _addressToAgentId[agentAddress] = agentId;
        

        
        emit AgentRegistered(agentId, agentName, agentAddress);
    }
    
    /**
     * @inheritdoc IIdentityRegistry
     */
    function updateAgent(
        uint256 agentId,
        string calldata newAgentEndpoint,
        string calldata newAgentName,
        address newAgentAddress
    ) external returns (bool success) {
        // Validate agent exists
        Record storage record = _records[agentId];
        if (record.owner == address(0)) {
            revert AgentNotFound();
        }
        
        // Check authorization
        if (msg.sender != record.owner) {
            revert UnauthorizedUpdate();
        }
        
        bool endpointChanged = bytes(newAgentEndpoint).length > 0;
        bool nameChanged = bytes(newAgentName).length > 0;
        bool addressChanged = newAgentAddress != address(0);
        
        // Validate new values if provided
        if (endpointChanged) {
            // SECURITY: Normalize new endpoint for consistent checking
            string memory normalizedNewEndpoint = _toLowercase(newAgentEndpoint);
            if (_endpointToAgentId[normalizedNewEndpoint] != 0) {
                revert DomainAlreadyRegistered();
            }
        }
        
        if (addressChanged) {
            if (_addressToAgentId[newAgentAddress] != 0) {
                revert AddressAlreadyRegistered();
            }
        }
        
        // Update endpoint if provided
        if (endpointChanged) {
            // SECURITY: Remove old endpoint mapping using normalized version
            string memory oldNormalizedEndpoint = _toLowercase(record.endpoint);
            delete _endpointToAgentId[oldNormalizedEndpoint];
            
            // SECURITY: Add new endpoint mapping using normalized version
            string memory normalizedNewEndpoint = _toLowercase(newAgentEndpoint);
            record.endpoint = newAgentEndpoint;
            _endpointToAgentId[normalizedNewEndpoint] = agentId;
        }
        
        // Update agent name if provided
        if (nameChanged) {
            record.name = newAgentName; // Update the agent name
        }
        
        // Update address if provided
        if (addressChanged) {
            // Remove old address mappings
            delete _addressToAgentId[record.owner];
            
            // Set new address
            record.owner = newAgentAddress;
            record.addressRecords[coinType] = abi.encodePacked(newAgentAddress);
            record.addr = newAgentAddress;
            
            _addressToAgentId[newAgentAddress] = agentId;
        }
        
        emit AgentUpdated(agentId, record.name, record.owner);
        return true;
    }

    // ============ Read Functions ============
    
    /**
     * @inheritdoc IIdentityRegistry
     */
    function getAgent(uint256 agentId) external view returns (AgentInfo memory agentInfo) {
        Record storage record = _records[agentId];
        if (record.owner == address(0)) {
            revert AgentNotFound();
        }
        
        // Convert Record to AgentInfo for backward compatibility
        agentInfo = AgentInfo({
            agentId: agentId,
            agentEndpoint: record.endpoint,
            agentName: record.name,
            agentAddress: record.owner
        });
    }
    
    /**
     * @inheritdoc IIdentityRegistry
     */
    function resolveByDomain(string calldata agentEndpoint) external view returns (AgentInfo memory agentInfo) {
        // SECURITY: Normalize endpoint for lookup to prevent case-variance bypass
        string memory normalizedEndpoint = _toLowercase(agentEndpoint);
        uint256 agentId = _endpointToAgentId[normalizedEndpoint];
        if (agentId == 0) {
            revert AgentNotFound();
        }
        
        Record storage record = _records[agentId];
        agentInfo = AgentInfo({
            agentId: agentId,
            agentEndpoint: record.endpoint,
            agentName: record.name,
            agentAddress: record.owner
        });
    }
    
    /**
     * @inheritdoc IIdentityRegistry
     */
    function resolveByAddress(address agentAddress) external view returns (AgentInfo memory agentInfo) {
        uint256 agentId = _addressToAgentId[agentAddress];
        if (agentId == 0) {
            revert AgentNotFound();
        }
        
        Record storage record = _records[agentId];
        agentInfo = AgentInfo({
            agentId: agentId,
            agentEndpoint: record.endpoint,
            agentName: record.name,
            agentAddress: record.owner
        });
    }
    
    /**
     * @inheritdoc IIdentityRegistry
     */
    function getAgentCount() external view returns (uint256 count) {
        return _agentIdCounter - 1; // Subtract 1 because we start from 1
    }
    
    /**
     * @inheritdoc IIdentityRegistry
     */
    function agentExists(uint256 agentId) external view returns (bool exists) {
        return _records[agentId].owner != address(0);
    }

    // ============ ENS-Compatible Functions ============
    
    /**
     * @inheritdoc IIdentityRegistry
     */
    function getCoinType() external view returns (uint256) {
        return coinType;
    }
    

    // ============ ENS Resolver Interface Implementation ============
    
    /**
     * @dev See {IERC165-supportsInterface}.
     */
    function supportsInterface(bytes4 interfaceId) public view virtual returns (bool) {
        return interfaceId == type(IENSIdentityRegistry).interfaceId ||
               interfaceId == type(IExtendedResolver).interfaceId ||
               interfaceId == type(IIdentityRegistry).interfaceId;
    }
    
    /**
     * @dev Returns the Ethereum address associated with an ENS node.
     * @param node The ENS node to query.
     * @return The associated address.
     */
    function addr(bytes32 node) public view returns (address payable) {
        uint256 agentId = uint256(node);
        Record storage record = _records[agentId];
        if (record.owner == address(0)) {
            return payable(address(0));
        }
        return payable(record.owner);
    }
    
    /**
     * @dev Returns the address associated with an ENS node.
     * @param node The ENS node to query.
     * @param _coinType The coin type to query.
     * @return The associated address.
     */
    function addr(bytes32 node, uint256 _coinType) public view returns (bytes memory) {
        uint256 agentId = uint256(node);
        Record storage record = _records[agentId];
        if (record.owner == address(0)) {
            return bytes("");
        }
        return record.addressRecords[_coinType];
    }
    
    /**
     * @dev Sets the address associated with an ENS node.
     * @param node The node to update.
     * @param newAddr The address to set.
     */
    function setAddr(bytes32 node, address newAddr) external {
        uint256 agentId = uint256(node);
        Record storage record = _records[agentId];
        if (record.owner == address(0)) {
            revert AgentNotFound();
        }
        
        // Check authorization
        if (msg.sender != record.owner) {
            revert UnauthorizedUpdate();
        }
        
        record.addressRecords[coinType] = abi.encodePacked(newAddr);
    }
    
    /**
     * @dev Sets the address associated with an ENS node.
     * @param node The node to update.
     * @param _coinType The coin type to set.
     * @param a The address to set.
     */
    function setAddr(bytes32 node, uint256 _coinType, bytes calldata a) external {
        uint256 agentId = uint256(node);
        Record storage record = _records[agentId];
        if (record.owner == address(0)) {
            revert AgentNotFound();
        }
        
        // Check authorization
        if (msg.sender != record.owner) {
            revert UnauthorizedUpdate();
        }
        
        record.addressRecords[_coinType] = a;
    }
    
    /**
     * @dev Returns the contenthash associated with an ENS node.
     * @param node The ENS node to query.
     * @return The associated contenthash.
     */
    function contenthash(bytes32 node) public view returns (bytes memory) {
        uint256 agentId = uint256(node);
        Record storage record = _records[agentId];
        if (record.owner == address(0)) {
            return bytes("");
        }
        return record.contenthash;
    }
    
    /**
     * @dev Sets the contenthash associated with an ENS node.
     * @param node The node to update.
     * @param hash The contenthash to set.
     */
    function setContenthash(bytes32 node, bytes calldata hash) external {
        uint256 agentId = uint256(node);
        Record storage record = _records[agentId];
        if (record.owner == address(0)) {
            revert AgentNotFound();
        }
        
        // Check authorization
        if (msg.sender != record.owner) {
            revert UnauthorizedUpdate();
        }
        
        record.contenthash = hash;
    }
    
    /**
     * @dev Returns the text data associated with an ENS node and key.
     * @param node The ENS node to query.
     * @param key The text data key to query.
     * @return The associated text data.
     */
    function text(bytes32 node, string memory key) public view returns (string memory) {
        uint256 agentId = uint256(node);
        Record storage record = _records[agentId];
        if (record.owner == address(0)) {
            return "";
        }
        
        // Handle protected records by converting dedicated fields to text
        bytes32 keyHash = keccak256(bytes(key));
        if (keyHash == keccak256(bytes(protectedAddressKey))) {
            return _addressToString(record.addr);
        } else if (keyHash == keccak256(bytes(protectedEndpointKey))) {
            return record.endpoint;
        }
        
        // Return regular text records
        return record.textRecords[key];
    }
    
    /**
     * @dev Returns the name associated with an ENS node.
     * @param node The ENS node to query.
     * @return The associated name.
     */
    function name(bytes32 node) public view returns (string memory) {
        uint256 agentId = uint256(node);
        Record storage record = _records[agentId];
        if (record.owner == address(0)) {
            return "";
        }
        
        return record.name;
    }
    
    /**
     * @dev Sets the text data associated with an ENS node and key.
     * @param node The node to update.
     * @param key The key to set.
     * @param value The text data value to set.
     */
    function setText(bytes32 node, string calldata key, string calldata value) external {
        uint256 agentId = uint256(node);
        Record storage record = _records[agentId];
        if (record.owner == address(0)) {
            revert AgentNotFound();
        }
        
        // Check authorization
        if (msg.sender != record.owner) {
            revert UnauthorizedUpdate();
        }
        
        // SECURITY: Protect configured address and endpoint records
        // These keys cannot be set via setText - they're managed internally
        bytes32 keyHash = keccak256(bytes(key));
        if (keyHash == keccak256(bytes(protectedAddressKey)) || 
            keyHash == keccak256(bytes(protectedEndpointKey))) {
            revert UnauthorizedUpdate();
        }
        
        record.textRecords[key] = value;
    }
    

    /**
     * @dev Performs ENS name resolution for the supplied name and resolution data (ENSIP-10).
     * @param nameParam The name to resolve, in normalised and DNS-encoded form.
     * @param data The resolution data, as specified in ENSIP-10.
     * @return The result of resolving the name.
     */
    function resolve(
        bytes calldata nameParam,
        bytes calldata data
    ) external view returns (bytes memory) {
        // Extract the selector from the data
        bytes4 selector = bytes4(data);
        
        if (selector == ADDR_SELECTOR) { // addr(bytes32)
            (bytes32 node) = abi.decode(data[4:], (bytes32));
            address result = addr(node);
            return abi.encode(result);
        } else if (selector == ADDR_COINTYPE_SELECTOR) { // addr(bytes32,uint256)
            (bytes32 node, uint256 coinTypeParam) = abi.decode(data[4:], (bytes32, uint256));
            bytes memory result = addr(node, coinTypeParam);
            return abi.encode(result);
        } else if (selector == TEXT_SELECTOR) { // text(bytes32,string)
            (bytes32 node, string memory key) = abi.decode(data[4:], (bytes32, string));
            string memory result = text(node, key);
            return abi.encode(result);
        } else if (selector == CONTENTHASH_SELECTOR) { // contenthash(bytes32)
            (bytes32 node) = abi.decode(data[4:], (bytes32));
            bytes memory result = contenthash(node);
            return abi.encode(result);
        } else if (selector == NAME_SELECTOR) { // name(bytes32)
            (bytes32 node) = abi.decode(data[4:], (bytes32));
            string memory result = name(node);
            return abi.encode(result);
        }
        
        revert("Unsupported function");
    }


    // ============ Internal Functions ============
    
    /**
     * @dev Converts a string to lowercase to prevent case-variance bypass attacks
     * @param str The input string to convert
     * @return result The lowercase version of the input string
     */
    function _toLowercase(string memory str) internal pure returns (string memory result) {
        bytes memory strBytes = bytes(str);
        bytes memory resultBytes = new bytes(strBytes.length);
        
        for (uint256 i = 0; i < strBytes.length; i++) {
            // Convert A-Z to a-z
            if (strBytes[i] >= 0x41 && strBytes[i] <= 0x5A) {
                resultBytes[i] = bytes1(uint8(strBytes[i]) + 32);
            } else {
                resultBytes[i] = strBytes[i];
            }
        }
        
        result = string(resultBytes);
    }
    
    /**
     * @dev Converts an address to its 0x hex string representation
     * @param addrParam The address to convert
     * @return The address as a 0x hex string
     */
    function _addressToString(address addrParam) internal pure returns (string memory) {
        bytes32 value = bytes32(uint256(uint160(addrParam)));
        bytes memory alphabet = "0123456789abcdef";
        bytes memory str = new bytes(42);
        str[0] = '0';
        str[1] = 'x';
        
        for (uint256 i = 0; i < 20; i++) {
            str[2 + i * 2] = alphabet[uint8(value[i + 12] >> 4)];
            str[3 + i * 2] = alphabet[uint8(value[i + 12] & 0x0f)];
        }
        
        return string(str);
    }
    
}