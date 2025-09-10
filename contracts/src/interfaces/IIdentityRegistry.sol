// SPDX-License-Identifier: MIT
pragma solidity ^0.8.19;

// Function selectors for ENS resolver functions
bytes4 constant ADDR_SELECTOR = 0x3b3b57de;  // addr(bytes32)
bytes4 constant ADDR_COINTYPE_SELECTOR = 0xf1cb7e06;  // addr(bytes32,uint256)
bytes4 constant TEXT_SELECTOR = 0x59d1d43c;  // text(bytes32,string)
bytes4 constant CONTENTHASH_SELECTOR = 0xbc1c58d1;  // contenthash(bytes32)
bytes4 constant NAME_SELECTOR = 0x691f3431;  // name(bytes32)

/**
 * @title IENSIdentityRegistry
 * @dev Standard ENS resolver interface
 */
interface IENSIdentityRegistry {
    function supportsInterface(bytes4 interfaceId) external view returns (bool);
    function addr(bytes32 node) external view returns (address payable);
    function addr(bytes32 node, uint256 coinType) external view returns (bytes memory);
    function contenthash(bytes32 node) external view returns (bytes memory);
    function text(bytes32 node, string memory key) external view returns (string memory);
    function name(bytes32 node) external view returns (string memory);
 
    function setAddr(bytes32 node, address addr) external;
    function setAddr(bytes32 node, uint256 coinType, bytes calldata a) external;
    function setContenthash(bytes32 node, bytes calldata hash) external;
    function setText(bytes32 node, string calldata key, string calldata value) external;
}

/**
 * @title IExtendedResolver
 * @dev Extended ENS resolver interface for wildcard resolution (ENSIP-10)
 */
interface IExtendedResolver {
    /**
     * @dev Performs ENS name resolution for the supplied name and resolution data.
     * @param name The name to resolve, in normalised and DNS-encoded form.
     * @param data The resolution data, as specified in ENSIP-10.
     * @return The result of resolving the name.
     */
    function resolve(
        bytes memory name,
        bytes memory data
    ) external view returns (bytes memory);
}

/**
 * @title IIdentityRegistry
 * @dev Interface for the Identity Registry as defined in ERC-8004 Trustless Agents
 * @notice This contract serves as the central registry for all agent identities
 */
interface IIdentityRegistry is IENSIdentityRegistry, IExtendedResolver {
    // ============ Events ============
    
    /**
     * @dev Emitted when a new agent is registered
     */
    event AgentRegistered(uint256 indexed agentId, string agentName, address agentAddress);
    
    /**
     * @dev Emitted when an agent's information is updated
     */
    event AgentUpdated(uint256 indexed agentId, string agentName, address agentAddress);

    // ============ Structs ============
    
    /**
     * @dev ENS-compatible record structure
     */
    struct Record {
        address owner;
        string name; // Store the original human-readable label
        mapping(string key => string value) textRecords;
        mapping(uint256 coinType => bytes addr) addressRecords;
        bytes contenthash;
        address addr; // Special address record for eth.8004x.eth
        string endpoint; // Special endpoint record for eth.mcp-x.endpoint
    }
    
    /**
     * @dev Agent information structure (legacy compatibility)
     */
    struct AgentInfo {
        uint256 agentId;
        string agentEndpoint;
        string agentName;
        address agentAddress;
    }

    // ============ Errors ============
    
    error AgentNotFound();
    error UnauthorizedUpdate();
    error UnauthorizedRegistration();
    error InvalidDomain();
    error InvalidAddress();
    error DomainAlreadyRegistered();
    error AddressAlreadyRegistered();

    // ============ Write Functions ============
    
    /**
     * @dev Register a new agent
     * @param agentEndpoint The endpoint where the agent's AgentCard is hosted
     * @param agentName The full ENS name for the agent (e.g., "vibecoder.neoagent.eth")
     * @param agentAddress The EVM address of the agent
     * @return agentId The unique identifier assigned to the agent
     */
    function newAgent(string calldata agentEndpoint, string calldata agentName, address agentAddress) external returns (uint256 agentId);
    
    /**
     * @dev Update an existing agent's information
     * @param agentId The agent's unique identifier
     * @param newAgentEndpoint New endpoint (empty string to keep current)
     * @param newAgentName New agent name (empty string to keep current)
     * @param newAgentAddress New address (zero address to keep current)
     * @return success True if update was successful
     * @notice Only callable by the agent's current address or authorized delegate
     */
    function updateAgent(
        uint256 agentId, 
        string calldata newAgentEndpoint,
        string calldata newAgentName,
        address newAgentAddress
    ) external returns (bool success);

    // ============ Read Functions ============
    
    /**
     * @dev Get agent information by ID
     * @param agentId The agent's unique identifier
     * @return agentInfo The agent's information
     */
    function getAgent(uint256 agentId) external view returns (AgentInfo memory agentInfo);
    
    /**
     * @dev Resolve agent by endpoint
     * @param agentEndpoint The agent's endpoint
     * @return agentInfo The agent's information
     */
    function resolveByDomain(string calldata agentEndpoint) external view returns (AgentInfo memory agentInfo);
    
    /**
     * @dev Resolve agent by address
     * @param agentAddress The agent's address
     * @return agentInfo The agent's information
     */
    function resolveByAddress(address agentAddress) external view returns (AgentInfo memory agentInfo);
    
    
    /**
     * @dev Get the total number of registered agents
     * @return count The total count of registered agents
     */
    function getAgentCount() external view returns (uint256 count);
    
    /**
     * @dev Check if an agent ID exists
     * @param agentId The agent ID to check
     * @return exists True if the agent exists
     */
    function agentExists(uint256 agentId) external view returns (bool exists);

    // ============ ENS-Compatible Functions ============
    
    /**
     * @dev Get the coin type for this registry
     * @return coinType The coin type used for address resolution
     */
    function getCoinType() external view returns (uint256 coinType);
    


}