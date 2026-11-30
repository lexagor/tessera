// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.24;

import {Test} from "forge-std/Test.sol";
import {ReceiptAnchor} from "../src/ReceiptAnchor.sol";

contract ReceiptAnchorTest is Test {
    ReceiptAnchor anchor;

    address constant ATTACKER = address(0xA11CE);
    address constant TENANT_SIGNER = address(0xB0B);

    function setUp() public {
        anchor = new ReceiptAnchor();
    }

    // ── Access control ────────────────────────────────────────────────────────

    function test_deployer_is_admin_and_may_anchor() public {
        bytes32 tenant = keccak256("tenant");
        assertEq(anchor.admin(), address(this));
        anchor.anchor(tenant, keccak256("root"), 1);
        assertEq(anchor.latestRoot(tenant), keccak256("root"));
    }

    /// The regression this contract was missing: an unregistered caller must not be able to
    /// publish a root that `verifyLatest` would then accept.
    function test_unauthorized_caller_cannot_anchor() public {
        bytes32 tenant = keccak256("acme");
        bytes32 leaf = keccak256("leaf");

        vm.prank(ATTACKER);
        vm.expectRevert(ReceiptAnchor.NotAuthorized.selector);
        anchor.anchor(tenant, leaf, 1);

        // Nothing was written, so an attacker cannot forge a "latest" root.
        assertEq(anchor.batchCount(tenant), 0);
        bytes32[] memory proof = new bytes32[](0);
        assertFalse(anchor.verifyLatest(tenant, leaf, proof));
    }

    /// An attacker anchoring after a legitimate batch must not replace the latest root.
    function test_unauthorized_caller_cannot_front_run_latest_root() public {
        bytes32 tenant = keccak256("acme");
        bytes32 honest = keccak256("honest-root");
        anchor.anchor(tenant, honest, 2);

        vm.prank(ATTACKER);
        vm.expectRevert(ReceiptAnchor.NotAuthorized.selector);
        anchor.anchor(tenant, keccak256("evil-root"), 2);

        bytes32[] memory proof = new bytes32[](1);
        proof[0] = keccak256("evil");
        assertFalse(anchor.verifyLatest(tenant, keccak256("evil"), proof));
        assertEq(anchor.latestRoot(tenant), honest);
    }

    function test_registered_tenant_signer_can_anchor_and_be_revoked() public {
        bytes32 tenant = keccak256("acme");
        anchor.setTenantSigner(tenant, TENANT_SIGNER, true);
        assertTrue(anchor.isTenantSigner(tenant, TENANT_SIGNER));

        vm.prank(TENANT_SIGNER);
        anchor.anchor(tenant, keccak256("tenant-root"), 3);
        assertEq(anchor.latestRoot(tenant), keccak256("tenant-root"));

        anchor.setTenantSigner(tenant, TENANT_SIGNER, false);
        vm.prank(TENANT_SIGNER);
        vm.expectRevert(ReceiptAnchor.NotAuthorized.selector);
        anchor.anchor(tenant, keccak256("after-revoke"), 3);
    }

    function test_tenant_signer_is_scoped_to_one_tenant() public {
        bytes32 tenantA = keccak256("a");
        bytes32 tenantB = keccak256("b");
        anchor.setTenantSigner(tenantA, TENANT_SIGNER, true);

        vm.prank(TENANT_SIGNER);
        vm.expectRevert(ReceiptAnchor.NotAuthorized.selector);
        anchor.anchor(tenantB, keccak256("root"), 1);
    }

    function test_only_admin_manages_signers() public {
        vm.prank(ATTACKER);
        vm.expectRevert(ReceiptAnchor.NotAdmin.selector);
        anchor.setTenantSigner(keccak256("acme"), ATTACKER, true);
    }

    function test_zero_address_signer_is_rejected() public {
        vm.expectRevert(ReceiptAnchor.ZeroAddress.selector);
        anchor.setTenantSigner(keccak256("acme"), address(0), true);
    }

    function test_admin_handover_is_two_step() public {
        address newAdmin = address(0xC0FFEE);

        vm.prank(ATTACKER);
        vm.expectRevert(ReceiptAnchor.NotAdmin.selector);
        anchor.transferAdmin(newAdmin);

        anchor.transferAdmin(newAdmin);
        assertEq(anchor.pendingAdmin(), newAdmin);
        assertEq(anchor.admin(), address(this));

        vm.prank(ATTACKER);
        vm.expectRevert(ReceiptAnchor.NotPendingAdmin.selector);
        anchor.acceptAdmin();

        vm.prank(newAdmin);
        anchor.acceptAdmin();
        assertEq(anchor.admin(), newAdmin);
        assertEq(anchor.pendingAdmin(), address(0));

        // The old admin loses the operator capability.
        vm.expectRevert(ReceiptAnchor.NotAuthorized.selector);
        anchor.anchor(keccak256("acme"), keccak256("root"), 1);
    }

    function test_latest_batch_reports_root_timestamp_and_count() public {
        bytes32 tenant = keccak256("acme");
        bytes32 root = keccak256("root");
        vm.warp(1_700_000_000);
        anchor.anchor(tenant, root, 7);

        ReceiptAnchor.Batch memory batch = anchor.latestBatch(tenant);
        assertEq(batch.merkleRoot, root);
        assertEq(batch.timestamp, 1_700_000_000);
        assertEq(batch.count, 7);
    }

    function test_anchor_and_latest_root() public {
        bytes32 tenant = keccak256("tenant");
        bytes32 root = keccak256("root");
        uint256 index = anchor.anchor(tenant, root, 10);
        assertEq(index, 0);
        assertEq(anchor.latestRoot(tenant), root);
        assertEq(anchor.batchCount(tenant), 1);
    }

    function test_revert_on_empty_batch() public {
        vm.expectRevert(ReceiptAnchor.EmptyBatch.selector);
        anchor.anchor(keccak256("tenant"), bytes32(0), 1);
    }

    function test_verify_latest_single_leaf() public {
        bytes32 tenant = keccak256("tenant");
        bytes32 leaf = keccak256("leaf");
        anchor.anchor(tenant, leaf, 1);
        bytes32[] memory proof = new bytes32[](0);
        assertTrue(anchor.verifyLatest(tenant, leaf, proof));
    }

    // ── Merkle convention helpers (mirror the Rust `merkle` module) ────────────

    function _pair(bytes32 a, bytes32 b) internal pure returns (bytes32) {
        return a <= b ? keccak256(abi.encodePacked(a, b)) : keccak256(abi.encodePacked(b, a));
    }

    /// Recomputes, in Solidity, the root that `apps/broker/src/merkle.rs`
    /// (`cross_language_root_matches_solidity`) produces for the same leaves.
    function test_cross_language_root() public pure {
        bytes32 l0 = keccak256(bytes("receipt-0"));
        bytes32 l1 = keccak256(bytes("receipt-1"));
        bytes32 l2 = keccak256(bytes("receipt-2"));
        bytes32 l3 = keccak256(bytes("receipt-3"));
        bytes32 root = _pair(_pair(l0, l1), _pair(l2, l3));
        assertEq(root, 0x9b273f5e529ec8c336d2e2f6a1b4cf3703f0ae1c460cad01a1b1851d870c22e5);
    }

    function test_verify_proof_sorted_pairs() public {
        bytes32 tenant = keccak256("tenant");
        bytes32 l0 = keccak256("a");
        bytes32 l1 = keccak256("b");
        bytes32 root = _pair(l0, l1);

        anchor.anchor(tenant, root, 2);

        bytes32[] memory proof = new bytes32[](1);
        proof[0] = l1;
        assertTrue(anchor.verifyLatest(tenant, l0, proof));
        assertTrue(anchor.verifyProof(root, l0, proof));
        assertFalse(anchor.verifyProof(root, keccak256("evil"), proof));
    }
}
