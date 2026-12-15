// SPDX-License-Identifier: UNLICENSED
pragma solidity ^0.8.26;

import {Test, console} from "forge-std/Test.sol";
import {Vm} from "forge-std/Vm.sol";
import {CalderaTokenV2} from "../src/CalderaTokenV2.sol";
import {OWNER_SAFE, ROLLBACK_SAFE_TX_PATH, UPGRADE_SAFE_TX_PATH, V1_IMPLEMENTATION} from "../script/UpgradeToV2.s.sol";

/// @dev The subset of the Safe v1.3.0 interface used here.
interface ISafe {
    function nonce() external view returns (uint256);
    function getOwners() external view returns (address[] memory);
    function getThreshold() external view returns (uint256);
    function approveHash(bytes32 hashToApprove) external;
    function getTransactionHash(
        address to,
        uint256 value,
        bytes calldata data,
        uint8 operation,
        uint256 safeTxGas,
        uint256 baseGas,
        uint256 gasPrice,
        address gasToken,
        address refundReceiver,
        uint256 nonce
    ) external view returns (bytes32);
    function execTransaction(
        address to,
        uint256 value,
        bytes calldata data,
        uint8 operation,
        uint256 safeTxGas,
        uint256 baseGas,
        uint256 gasPrice,
        address gasToken,
        address payable refundReceiver,
        bytes memory signatures
    ) external payable returns (bool);
}

/// @notice Starting from the live, already-upgraded token (V2, with the exploiter frozen), rolls back to V1
///         by executing `upgrade/rollback-to-v1.safe.json` through the Safe itself: three real owners
///         approve the Safe tx hash and anyone submits `execTransaction`, so the Safe checks the
///         signatures and nonce exactly as it would on mainnet. Skipped unless `MAINNET_RPC_URL` is set.
contract CalderaTokenV2RollbackMainnetTest is Test {
    CalderaTokenV2 internal constant TOKEN = CalderaTokenV2(0xE2AD0BF751834f2fbdC62A41014f84d67cA1de2A);
    ISafe internal constant SAFE = ISafe(OWNER_SAFE);
    address internal constant V2_IMPLEMENTATION = 0xFbd4ee3E73744904C5a228262C74d3ed2C5Ec733;
    address internal constant EXPLOITER = 0x5227f603C1eE34CE3C06eFe6477003BDfCCB2f8c;
    bytes32 internal constant IMPLEMENTATION_SLOT = 0x360894a13ba1a3210667c828492db98dca3e2076cc3735a920a3ca505d382bbc;
    // keccak256 of the runtime code at the V1 implementation 0x1a91cAf199a6B309d9C74a9b43AeD8C6674D6e43 (verified on Etherscan)
    bytes32 internal constant V1_CODEHASH = 0xaa7bb0646b2c535d62b84c023381204cc358e606cd4313e92e39f6842164458d;

    // Exploiter, deployer, owner Safe, and a few holders seen in recent transfers
    address[] internal holders = [
        EXPLOITER,
        0x0f6fB700cbA98E1244A50C075d94B3365536404c,
        OWNER_SAFE,
        0xf89d7b9c864f589bbF53a82105107622B35EaA40,
        0x572De714a42a2cf8A6Edc4574c6Ef764eB2344F1,
        0xED9Ab5BC05A0152B9dC2f7902e8369Af7bC18771
    ];

    modifier onUpgradedMainnetFork() {
        string memory rpcUrl = vm.envOr("MAINNET_RPC_URL", string(""));
        if (bytes(rpcUrl).length == 0) {
            vm.skip(true);
        } else {
            vm.createSelectFork(rpcUrl);
            // This test is about reverting the live upgrade, so mainnet must already be on V2 with the freeze
            assertEq(_implementation(), V2_IMPLEMENTATION, "mainnet is not on V2");
            assertTrue(TOKEN.isFrozen(EXPLOITER), "exploiter not frozen on mainnet");
            _;
        }
    }

    // Live state recorded before the rollback
    uint256 internal totalSupplyBefore;
    address internal ownerBefore;
    uint256 internal mintCapBipsBefore;
    uint256 internal nextMintBefore;
    bytes32 internal domainSeparatorBefore;
    uint256[] internal balancesBefore;
    uint256[] internal votesBefore;
    address[] internal delegatesBefore;
    uint256[] internal noncesBefore;

    function testRollbackThroughSafe() public onUpgradedMainnetFork {
        _snapshot();
        uint256 safeNonce = SAFE.nonce();

        vm.record();
        vm.recordLogs();
        bytes32 safeTxHash = _executeThroughSafe(ROLLBACK_SAFE_TX_PATH);
        console.log("rollback executed at Safe nonce", safeNonce);
        console.logBytes32(safeTxHash);

        // The Safe executed it, emitted ExecutionSuccess for this hash, and advanced its nonce
        assertEq(SAFE.nonce(), safeNonce + 1);
        _checkRollbackLogs(safeTxHash);

        // On the token, only the implementation pointer was written
        (, bytes32[] memory writes) = vm.accesses(address(TOKEN));
        for (uint256 i = 0; i < writes.length; i++) {
            assertEq(writes[i], IMPLEMENTATION_SLOT, "rollback wrote to an unexpected slot");
        }

        // Back on the original, verified V1 code, with all state intact
        assertEq(_implementation(), V1_IMPLEMENTATION);
        assertEq(V1_IMPLEMENTATION.codehash, V1_CODEHASH);
        _assertStateUnchanged();

        // V1 has no freeze check, so rolling back releases the exploiter's tokens...
        address recipient = makeAddr("recipient");
        vm.prank(EXPLOITER);
        TOKEN.transfer(recipient, 1);
        assertEq(TOKEN.balanceOf(recipient), 1);
        // ...but the frozen flag stays in storage (mapping at slot 2)
        assertEq(uint256(vm.load(address(TOKEN), keccak256(abi.encode(EXPLOITER, uint256(2))))), 1);

        // Re-applying V2 through the Safe restores the freeze with no new freeze call
        _executeThroughSafe(UPGRADE_SAFE_TX_PATH);
        assertEq(_implementation(), V2_IMPLEMENTATION);
        assertTrue(TOKEN.isFrozen(EXPLOITER));
        vm.prank(EXPLOITER);
        vm.expectRevert(abi.encodeWithSelector(CalderaTokenV2.AccountFrozen.selector, EXPLOITER));
        TOKEN.transfer(recipient, 1);
    }

    function _snapshot() internal {
        totalSupplyBefore = TOKEN.totalSupply();
        ownerBefore = TOKEN.owner();
        mintCapBipsBefore = TOKEN.mintCapBips();
        nextMintBefore = TOKEN.nextMint();
        domainSeparatorBefore = TOKEN.DOMAIN_SEPARATOR();
        for (uint256 i = 0; i < holders.length; i++) {
            balancesBefore.push(TOKEN.balanceOf(holders[i]));
            votesBefore.push(TOKEN.getVotes(holders[i]));
            delegatesBefore.push(TOKEN.delegates(holders[i]));
            noncesBefore.push(TOKEN.nonces(holders[i]));
        }
    }

    function _assertStateUnchanged() internal view {
        assertEq(TOKEN.totalSupply(), totalSupplyBefore);
        assertEq(TOKEN.owner(), ownerBefore);
        assertEq(TOKEN.pendingOwner(), address(0));
        assertEq(TOKEN.mintCapBips(), mintCapBipsBefore);
        assertEq(TOKEN.nextMint(), nextMintBefore);
        assertEq(TOKEN.DOMAIN_SEPARATOR(), domainSeparatorBefore);
        for (uint256 i = 0; i < holders.length; i++) {
            assertEq(TOKEN.balanceOf(holders[i]), balancesBefore[i]);
            assertEq(TOKEN.getVotes(holders[i]), votesBefore[i]);
            assertEq(TOKEN.delegates(holders[i]), delegatesBefore[i]);
            assertEq(TOKEN.nonces(holders[i]), noncesBefore[i]);
        }
    }

    function _checkRollbackLogs(bytes32 safeTxHash) internal {
        bool sawUpgraded;
        bool sawSuccess;
        Vm.Log[] memory logs = vm.getRecordedLogs();
        for (uint256 i = 0; i < logs.length; i++) {
            if (logs[i].emitter == address(TOKEN) && logs[i].topics[0] == keccak256("Upgraded(address)")) {
                assertEq(logs[i].topics[1], bytes32(uint256(uint160(V1_IMPLEMENTATION))));
                sawUpgraded = true;
            }
            if (logs[i].emitter == address(SAFE) && logs[i].topics[0] == keccak256("ExecutionSuccess(bytes32,uint256)"))
            {
                (bytes32 executedHash,) = abi.decode(logs[i].data, (bytes32, uint256));
                assertEq(executedHash, safeTxHash);
                sawSuccess = true;
            }
        }
        assertTrue(sawUpgraded && sawSuccess, "missing Upgraded or ExecutionSuccess event");
    }

    /// @dev Executes the transaction in a Safe Transaction Builder file through `execTransaction`, using
    ///      on-chain hash approvals from `threshold` real owners (the Safe's "approved hash" signature type).
    function _executeThroughSafe(string memory path) internal returns (bytes32 safeTxHash) {
        string memory json = vm.readFile(path);
        address to = vm.parseJsonAddress(json, ".transactions[0].to");
        bytes memory data = vm.parseJsonBytes(json, ".transactions[0].data");
        safeTxHash = SAFE.getTransactionHash(to, 0, data, 0, 0, 0, 0, address(0), address(0), SAFE.nonce());

        address[] memory signers = _sortedSigners();
        bytes memory signatures;
        for (uint256 i = 0; i < signers.length; i++) {
            vm.prank(signers[i]);
            SAFE.approveHash(safeTxHash);
            signatures = abi.encodePacked(signatures, bytes32(uint256(uint160(signers[i]))), bytes32(0), uint8(1));
        }

        vm.prank(makeAddr("executor"));
        assertTrue(SAFE.execTransaction(to, 0, data, 0, 0, 0, 0, address(0), payable(address(0)), signatures));
    }

    /// @dev The first `threshold` owners, sorted ascending (the Safe requires signatures in address order).
    function _sortedSigners() internal view returns (address[] memory signers) {
        address[] memory owners = SAFE.getOwners();
        signers = new address[](SAFE.getThreshold());
        for (uint256 i = 0; i < signers.length; i++) {
            signers[i] = owners[i];
        }
        for (uint256 i = 0; i < signers.length; i++) {
            for (uint256 j = i + 1; j < signers.length; j++) {
                if (signers[j] < signers[i]) (signers[i], signers[j]) = (signers[j], signers[i]);
            }
        }
    }

    function _implementation() internal view returns (address) {
        return address(uint160(uint256(vm.load(address(TOKEN), IMPLEMENTATION_SLOT))));
    }
}
