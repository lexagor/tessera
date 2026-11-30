// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.24;

/// @title ReceiptAnchor
/// @notice Anchors Merkle roots of Tessera receipt batches so that any receipt can be
///         verified against an immutable, append-only record without revealing payloads.
/// @dev Batches are append-only; roots are keyed by tenant. `verifyLatest` is only as
///      trustworthy as the access control on `anchor`, so anchoring is permissioned:
///      the deployer (the broker's anchor operator) may anchor for any tenant, and a
///      tenant may additionally be granted one or more dedicated signer addresses.
contract ReceiptAnchor {
    struct Batch {
        bytes32 merkleRoot;
        uint64 timestamp;
        uint64 count;
    }

    /// tenant => index => batch
    mapping(bytes32 => mapping(uint256 => Batch)) public batches;
    /// tenant => number of anchored batches
    mapping(bytes32 => uint256) public batchCount;
    /// tenant => signer => may anchor for that tenant
    mapping(bytes32 => mapping(address => bool)) public isTenantSigner;

    /// The anchor operator (deployer). May anchor for any tenant and manage signers.
    address public admin;
    /// Pending admin for the two-step handover.
    address public pendingAdmin;

    event Anchored(bytes32 indexed tenant, uint256 indexed index, bytes32 merkleRoot, uint64 timestamp, uint64 count);
    event TenantSignerSet(bytes32 indexed tenant, address indexed signer, bool authorized);
    event AdminTransferStarted(address indexed currentAdmin, address indexed pendingAdmin);
    event AdminTransferred(address indexed previousAdmin, address indexed newAdmin);

    error EmptyBatch();
    error NotAuthorized();
    error NotAdmin();
    error NotPendingAdmin();
    error ZeroAddress();

    constructor() {
        admin = msg.sender;
        emit AdminTransferred(address(0), msg.sender);
    }

    modifier onlyAdmin() {
        if (msg.sender != admin) revert NotAdmin();
        _;
    }

    /// @dev Only the anchor operator or a signer explicitly registered for this tenant may
    ///      append to the tenant's batch list. Without this, anyone could publish a root and
    ///      `verifyLatest` would happily verify an attacker-chosen batch.
    modifier onlyTenant(bytes32 tenant) {
        if (msg.sender != admin && !isTenantSigner[tenant][msg.sender]) revert NotAuthorized();
        _;
    }

    /// @notice Authorize or revoke a dedicated anchoring signer for a tenant.
    function setTenantSigner(bytes32 tenant, address signer, bool authorized) external onlyAdmin {
        if (signer == address(0)) revert ZeroAddress();
        isTenantSigner[tenant][signer] = authorized;
        emit TenantSignerSet(tenant, signer, authorized);
    }

    /// @notice Start a two-step handover of the anchor operator role.
    function transferAdmin(address newAdmin) external onlyAdmin {
        if (newAdmin == address(0)) revert ZeroAddress();
        pendingAdmin = newAdmin;
        emit AdminTransferStarted(admin, newAdmin);
    }

    /// @notice Complete the handover. Must be called by the pending admin.
    function acceptAdmin() external {
        if (msg.sender != pendingAdmin) revert NotPendingAdmin();
        address previous = admin;
        admin = pendingAdmin;
        pendingAdmin = address(0);
        emit AdminTransferred(previous, admin);
    }

    /// @notice Anchor a new batch root for a tenant.
    function anchor(bytes32 tenant, bytes32 merkleRoot, uint64 count)
        external
        onlyTenant(tenant)
        returns (uint256 index)
    {
        if (merkleRoot == bytes32(0) || count == 0) revert EmptyBatch();
        index = batchCount[tenant]++;
        batches[tenant][index] = Batch({merkleRoot: merkleRoot, timestamp: uint64(block.timestamp), count: count});
        emit Anchored(tenant, index, merkleRoot, uint64(block.timestamp), count);
    }

    /// @notice Return the most recent anchored batch for a tenant.
    function latestBatch(bytes32 tenant) external view returns (Batch memory) {
        uint256 n = batchCount[tenant];
        if (n == 0) return Batch({merkleRoot: bytes32(0), timestamp: 0, count: 0});
        return batches[tenant][n - 1];
    }

    /// @notice Return the most recent anchored root for a tenant.
    function latestRoot(bytes32 tenant) external view returns (bytes32) {
        uint256 n = batchCount[tenant];
        if (n == 0) return bytes32(0);
        return batches[tenant][n - 1].merkleRoot;
    }

    /// @notice Verify a leaf against the latest root for a tenant, given a Merkle proof.
    function verifyLatest(bytes32 tenant, bytes32 leaf, bytes32[] calldata proof) external view returns (bool) {
        uint256 n = batchCount[tenant];
        if (n == 0) return false;
        return _verify(proof, batches[tenant][n - 1].merkleRoot, leaf);
    }

    /// @notice Verify a leaf against an arbitrary root, given a Merkle proof.
    function verifyProof(bytes32 root, bytes32 leaf, bytes32[] calldata proof) external pure returns (bool) {
        return _verify(proof, root, leaf);
    }

    function _verify(bytes32[] calldata proof, bytes32 root, bytes32 leaf) internal pure returns (bool) {
        bytes32 computed = leaf;
        for (uint256 i = 0; i < proof.length; i++) {
            bytes32 p = proof[i];
            computed =
                computed <= p ? keccak256(abi.encodePacked(computed, p)) : keccak256(abi.encodePacked(p, computed));
        }
        return computed == root;
    }
}
