// SPDX-License-Identifier: UNLICENSED
pragma solidity ^0.8.26;

import {ERC1967Utils} from "@openzeppelin/contracts/proxy/ERC1967/ERC1967Utils.sol";
import {UUPSUpgradeable} from "@openzeppelin/contracts-upgradeable/proxy/utils/UUPSUpgradeable.sol";
import {Test} from "forge-std/Test.sol";
import {Vm} from "forge-std/Vm.sol";
import {CalderaTokenV2} from "../src/CalderaTokenV2.sol";
import {
    CALDERA_TOKEN_V2_SALT,
    OWNER_SAFE,
    ROLLBACK_SAFE_TX_PATH,
    UPGRADE_SAFE_TX_PATH,
    V1_IMPLEMENTATION
} from "../script/UpgradeToV2.s.sol";

/// @notice Upgrades the live ERA token to V2 on a mainnet fork by executing the exact transactions in
///         `upgrade/*.safe.json` as the owner Safe, against the implementation at its deterministic address
///         (deployed the same way as `script/UpgradeToV2.s.sol`, unless already on mainnet). Checks that
///         existing state is untouched, freezing works, and rollback works. Skipped unless `MAINNET_RPC_URL` is set.
contract CalderaTokenV2MainnetTest is Test {
    CalderaTokenV2 internal constant TOKEN = CalderaTokenV2(0xE2AD0BF751834f2fbdC62A41014f84d67cA1de2A);
    // V2 went live at block 26302097 (Safe nonce 22, tx 0x8bca826e…). These tests replay the V2 upgrade,
    // so they fork the block before it, when the proxy was still on V1. That needs an archive RPC.
    uint256 internal constant LAST_V1_BLOCK = 26302096;
    bytes32 internal constant IMPLEMENTATION_SLOT = 0x360894a13ba1a3210667c828492db98dca3e2076cc3735a920a3ca505d382bbc;

    // Deployer, owner Safe, and a few holders seen in recent transfers
    address[] internal holders = [
        0x0f6fB700cbA98E1244A50C075d94B3365536404c,
        0xf001A29287d960e4cBDdb5ebbe8289a1a5CDBf3A,
        0xf89d7b9c864f589bbF53a82105107622B35EaA40,
        0x572De714a42a2cf8A6Edc4574c6Ef764eB2344F1,
        0xED9Ab5BC05A0152B9dC2f7902e8369Af7bC18771
    ];

    // Address labeled "Binance Hot Wallet Exploiter 2", and the Safe file that upgrades and freezes it atomically
    address internal constant EXPLOITER = 0x5227f603C1eE34CE3C06eFe6477003BDfCCB2f8c;
    string internal constant UPGRADE_AND_FREEZE_SAFE_TX_PATH =
        "upgrade/upgrade-and-freeze-0x5227f603C1eE34CE3C06eFe6477003BDfCCB2f8c.safe.json";

    address internal owner;
    CalderaTokenV2 internal implementation;

    modifier onMainnetFork() {
        string memory rpcUrl = vm.envOr("MAINNET_RPC_URL", string(""));
        if (bytes(rpcUrl).length == 0) {
            vm.skip(true);
        } else {
            vm.createSelectFork(rpcUrl, LAST_V1_BLOCK);
            owner = TOKEN.owner();
            implementation = CalderaTokenV2(_deployImplementation());
            _;
        }
    }

    /// @dev Same CREATE2 deployment as the script; skipped if the implementation is already on mainnet.
    function _deployImplementation() internal returns (address deployed) {
        bytes memory initCode = type(CalderaTokenV2).creationCode;
        deployed = vm.computeCreate2Address(CALDERA_TOKEN_V2_SALT, keccak256(initCode));
        if (deployed.code.length == 0) {
            (bool success,) = CREATE2_FACTORY.call(abi.encodePacked(CALDERA_TOKEN_V2_SALT, initCode));
            require(success && deployed.code.length > 0, "CREATE2 deployment failed");
        }
    }

    /// @dev Executes the transaction from a Safe Transaction Builder file as the token owner.
    function _executeSafeTx(string memory path) internal {
        string memory json = vm.readFile(path);
        address to = vm.parseJsonAddress(json, ".transactions[0].to");
        bytes memory data = vm.parseJsonBytes(json, ".transactions[0].data");
        vm.prank(owner);
        (bool success,) = to.call(data);
        assertTrue(success, string.concat("Safe transaction reverted: ", path));
    }

    function _upgrade() internal {
        _executeSafeTx(UPGRADE_SAFE_TX_PATH);
    }

    function testSafeFilesTargetLiveDeployment() public onMainnetFork {
        assertEq(owner, OWNER_SAFE, "token owner changed");
        assertEq(address(uint160(uint256(vm.load(address(TOKEN), IMPLEMENTATION_SLOT)))), V1_IMPLEMENTATION);
    }

    function testUpgradeOnlyChangesImplementationSlot() public onMainnetFork {
        vm.record();
        _upgrade();
        (, bytes32[] memory writes) = vm.accesses(address(TOKEN));
        for (uint256 i = 0; i < writes.length; i++) {
            assertEq(writes[i], IMPLEMENTATION_SLOT, "upgrade wrote to an unexpected slot");
        }
        assertEq(address(uint160(uint256(vm.load(address(TOKEN), IMPLEMENTATION_SLOT)))), address(implementation));
    }

    function testUpgradePreservesState() public onMainnetFork {
        string memory name = TOKEN.name();
        string memory symbol = TOKEN.symbol();
        uint256 totalSupply = TOKEN.totalSupply();
        uint256 mintCapBips = TOKEN.mintCapBips();
        uint256 nextMint = TOKEN.nextMint();
        address pendingOwner = TOKEN.pendingOwner();
        bytes32 domainSeparator = TOKEN.DOMAIN_SEPARATOR();
        uint256 pastTotalSupply = TOKEN.getPastTotalSupply(block.number - 1);
        uint256[] memory balances = new uint256[](holders.length);
        uint256[] memory votes = new uint256[](holders.length);
        address[] memory delegates = new address[](holders.length);
        uint256[] memory nonces = new uint256[](holders.length);
        for (uint256 i = 0; i < holders.length; i++) {
            balances[i] = TOKEN.balanceOf(holders[i]);
            votes[i] = TOKEN.getVotes(holders[i]);
            delegates[i] = TOKEN.delegates(holders[i]);
            nonces[i] = TOKEN.nonces(holders[i]);
        }

        _upgrade();

        assertEq(TOKEN.name(), name);
        assertEq(TOKEN.symbol(), symbol);
        assertEq(TOKEN.totalSupply(), totalSupply);
        assertEq(TOKEN.owner(), owner);
        assertEq(TOKEN.pendingOwner(), pendingOwner);
        assertEq(TOKEN.mintCapBips(), mintCapBips);
        assertEq(TOKEN.nextMint(), nextMint);
        assertEq(TOKEN.DOMAIN_SEPARATOR(), domainSeparator);
        assertEq(TOKEN.getPastTotalSupply(block.number - 1), pastTotalSupply);
        for (uint256 i = 0; i < holders.length; i++) {
            assertEq(TOKEN.balanceOf(holders[i]), balances[i]);
            assertEq(TOKEN.getVotes(holders[i]), votes[i]);
            assertEq(TOKEN.delegates(holders[i]), delegates[i]);
            assertEq(TOKEN.nonces(holders[i]), nonces[i]);
            assertFalse(TOKEN.isFrozen(holders[i]));
        }
    }

    function testFreezeAfterUpgrade() public onMainnetFork {
        _upgrade();
        address holder = _largestHolder();
        address recipient = makeAddr("recipient");

        vm.prank(owner);
        TOKEN.freeze(holder);
        vm.prank(holder);
        vm.expectRevert(abi.encodeWithSelector(CalderaTokenV2.AccountFrozen.selector, holder));
        TOKEN.transfer(recipient, 1);

        vm.prank(owner);
        TOKEN.unfreeze(holder);
        vm.prank(holder);
        TOKEN.transfer(recipient, 1);
        assertEq(TOKEN.balanceOf(recipient), 1);
    }

    function testRollbackToV1PreservesState() public onMainnetFork {
        address v1 = V1_IMPLEMENTATION;
        address holder = _largestHolder();
        address recipient = makeAddr("recipient");
        uint256 holderBalance = TOKEN.balanceOf(holder);
        uint256 totalSupply = TOKEN.totalSupply();

        _upgrade();
        vm.prank(owner);
        TOKEN.freeze(holder);
        vm.prank(holder);
        vm.expectRevert(abi.encodeWithSelector(CalderaTokenV2.AccountFrozen.selector, holder));
        TOKEN.transfer(recipient, 1);

        // Roll back to the original implementation: one Safe transaction, no redeploy
        _executeSafeTx(ROLLBACK_SAFE_TX_PATH);
        assertEq(address(uint160(uint256(vm.load(address(TOKEN), IMPLEMENTATION_SLOT)))), v1);
        assertEq(TOKEN.balanceOf(holder), holderBalance);
        assertEq(TOKEN.totalSupply(), totalSupply);
        assertEq(TOKEN.owner(), owner);

        // V1 ignores the freeze flags, so the holder can transfer again
        vm.prank(holder);
        TOKEN.transfer(recipient, 1);
        assertEq(TOKEN.balanceOf(recipient), 1);

        // The flags stay in storage, so upgrading to V2 again re-applies earlier freezes
        _upgrade();
        assertTrue(TOKEN.isFrozen(holder));
    }

    function testRollbackAfterUpgradeAndFreeze() public onMainnetFork {
        uint256 exploiterBalance = TOKEN.balanceOf(EXPLOITER);
        uint256 totalSupply = TOKEN.totalSupply();
        address recipient = makeAddr("recipient");

        _executeSafeTx(UPGRADE_AND_FREEZE_SAFE_TX_PATH);
        assertTrue(TOKEN.isFrozen(EXPLOITER));

        // Roll back to V1 with the rollback Safe file: state is preserved...
        _executeSafeTx(ROLLBACK_SAFE_TX_PATH);
        assertEq(address(uint160(uint256(vm.load(address(TOKEN), IMPLEMENTATION_SLOT)))), V1_IMPLEMENTATION);
        assertEq(TOKEN.balanceOf(EXPLOITER), exploiterBalance);
        assertEq(TOKEN.totalSupply(), totalSupply);
        assertEq(TOKEN.owner(), owner);

        // ...but V1 has no freeze check, so the exploiter can move tokens again
        vm.prank(EXPLOITER);
        TOKEN.transfer(recipient, 1);
        assertEq(TOKEN.balanceOf(recipient), 1);

        // The flag is still in storage: re-applying V2 freezes the exploiter again, with no new freeze call
        _upgrade();
        assertTrue(TOKEN.isFrozen(EXPLOITER));
        vm.prank(EXPLOITER);
        vm.expectRevert(abi.encodeWithSelector(CalderaTokenV2.AccountFrozen.selector, EXPLOITER));
        TOKEN.transfer(recipient, 1);
    }

    function testCannotUpgradeToNonUUPSAddress() public onMainnetFork {
        _upgrade();

        // An address with no code (e.g. a typo) reverts
        vm.prank(owner);
        vm.expectRevert();
        TOKEN.upgradeToAndCall(makeAddr("typo"), "");

        // So does a contract that isn't a UUPS implementation (here, the proxy itself)
        vm.prank(owner);
        vm.expectRevert(abi.encodeWithSelector(ERC1967Utils.ERC1967InvalidImplementation.selector, address(TOKEN)));
        TOKEN.upgradeToAndCall(address(TOKEN), "");

        assertEq(address(uint160(uint256(vm.load(address(TOKEN), IMPLEMENTATION_SLOT)))), address(implementation));
    }

    function testUpgradeAndFreezeSafeFile() public onMainnetFork {
        // The file is exactly one call to the token: upgrade to V2, then freeze the exploiter
        string memory json = vm.readFile(UPGRADE_AND_FREEZE_SAFE_TX_PATH);
        assertEq(vm.parseJsonAddress(json, ".transactions[0].to"), address(TOKEN));
        assertEq(vm.parseJsonString(json, ".transactions[0].value"), "0");
        assertEq(
            vm.parseJsonBytes(json, ".transactions[0].data"),
            abi.encodeCall(
                UUPSUpgradeable.upgradeToAndCall,
                (address(implementation), abi.encodeCall(CalderaTokenV2.freeze, (EXPLOITER)))
            )
        );
        assertFalse(vm.keyExistsJson(json, ".transactions[1]"));

        uint256 exploiterBalance = TOKEN.balanceOf(EXPLOITER);
        uint256 totalSupply = TOKEN.totalSupply();

        vm.record();
        vm.recordLogs();
        _executeSafeTx(UPGRADE_AND_FREEZE_SAFE_TX_PATH);

        // Only the implementation pointer and the exploiter's frozen flag (mapping at slot 2) are written
        bytes32 frozenSlot = keccak256(abi.encode(EXPLOITER, uint256(2)));
        (, bytes32[] memory writes) = vm.accesses(address(TOKEN));
        for (uint256 i = 0; i < writes.length; i++) {
            assertTrue(writes[i] == IMPLEMENTATION_SLOT || writes[i] == frozenSlot, "unexpected storage write");
        }

        // Upgraded(implementation) and Frozen(exploiter), both from the token, in the same transaction
        Vm.Log[] memory logs = vm.getRecordedLogs();
        assertEq(logs.length, 2);
        assertEq(logs[0].emitter, address(TOKEN));
        assertEq(logs[0].topics[0], keccak256("Upgraded(address)"));
        assertEq(logs[0].topics[1], bytes32(uint256(uint160(address(implementation)))));
        assertEq(logs[1].emitter, address(TOKEN));
        assertEq(logs[1].topics[0], CalderaTokenV2.Frozen.selector);
        assertEq(logs[1].topics[1], bytes32(uint256(uint160(EXPLOITER))));

        assertEq(address(uint160(uint256(vm.load(address(TOKEN), IMPLEMENTATION_SLOT)))), address(implementation));
        assertTrue(TOKEN.isFrozen(EXPLOITER));
        assertEq(TOKEN.balanceOf(EXPLOITER), exploiterBalance);
        assertEq(TOKEN.totalSupply(), totalSupply);
        assertEq(TOKEN.owner(), owner);

        // The exploiter can't move tokens, directly or through an approved spender
        address spender = makeAddr("spender");
        vm.prank(EXPLOITER);
        vm.expectRevert(abi.encodeWithSelector(CalderaTokenV2.AccountFrozen.selector, EXPLOITER));
        TOKEN.transfer(spender, 1);
        vm.prank(EXPLOITER);
        TOKEN.approve(spender, 1);
        vm.prank(spender);
        vm.expectRevert(abi.encodeWithSelector(CalderaTokenV2.AccountFrozen.selector, EXPLOITER));
        TOKEN.transferFrom(EXPLOITER, spender, 1);

        // Everyone else is unaffected
        address holder = _largestHolder();
        vm.prank(holder);
        TOKEN.transfer(spender, 1);
        assertEq(TOKEN.balanceOf(spender), 1);
    }

    function _largestHolder() internal view returns (address holder) {
        for (uint256 i = 0; i < holders.length; i++) {
            if (TOKEN.balanceOf(holders[i]) > TOKEN.balanceOf(holder)) holder = holders[i];
        }
        require(TOKEN.balanceOf(holder) > 0, "no holder with a balance");
    }
}
