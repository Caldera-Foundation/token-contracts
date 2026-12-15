// SPDX-License-Identifier: UNLICENSED
pragma solidity ^0.8.26;

import {Test} from "forge-std/Test.sol";
import {Vm} from "forge-std/Vm.sol";
import {CalderaTokenV2} from "../src/CalderaTokenV2.sol";
import {OWNER_SAFE} from "../script/UpgradeToV2.s.sol";

/// @dev The subset of Uniswap's Permit2 (AllowanceTransfer) used here.
interface IPermit2 {
    function approve(address token, address spender, uint160 amount, uint48 expiration) external;
    function transferFrom(address from, address to, uint160 amount, address token) external;
}

/// @dev The subset of Caldera's Metalayer MetaERC20Hub (the Ethereum-side ERA bridge) used here.
interface IMetaERC20Hub {
    function transferRemote(
        uint32 recipientDomain,
        bytes32 recipientAddress,
        uint256 amount,
        uint256 gasLimit,
        uint8 finalityState
    ) external payable returns (bytes32 transferId);
    function lockedBalance() external view returns (uint256);
    function token() external view returns (address);
    function metalayerRouter() external view returns (address);
    function metaERC20Addresses(uint32 domain) external view returns (bytes32);
}

struct ReadOperation {
    uint32 domain;
    address target;
    bytes callData;
}

/// @dev The Metalayer router's fee quote. The fee depends on destination and gas limit, not message content.
interface IMetalayerRouter {
    function quoteDispatch(
        uint32 destinationDomain,
        bytes32 recipientAddress,
        ReadOperation[] calldata reads,
        bytes calldata writeCallData,
        uint8 finalityState,
        uint256 gasLimit
    ) external returns (uint256);
}

/// @notice Against the live, upgraded token (V2, with the exploiter frozen), checks that allowances from a
///         frozen account can't be spent, however they were granted: a plain `approve`, Uniswap's Permit2
///         (which DEX routers and aggregators use), or an EIP-2612 `permit` signature. Each case also
///         unfreezes on the fork to show the freeze is what blocks it. Also executes every
///         `upgrade/freeze-*.safe.json` file as the Safe. Skipped unless `MAINNET_RPC_URL` is set.
contract CalderaTokenV2LiveFreezeMainnetTest is Test {
    CalderaTokenV2 internal constant TOKEN = CalderaTokenV2(0xE2AD0BF751834f2fbdC62A41014f84d67cA1de2A);
    IPermit2 internal constant PERMIT2 = IPermit2(0x000000000022D473030F116dDEE9F6B43aC78BA3);
    // Metalayer hub: locks ERA on Ethereum while it's bridged to Arbitrum, Base and BNB Chain
    IMetaERC20Hub internal constant METALAYER_HUB = IMetaERC20Hub(0x1eC941e963f2eb272024690467BBBC7CC8Cb1eF8);
    uint32 internal constant ARBITRUM_DOMAIN = 42161;
    address internal constant V2_IMPLEMENTATION = 0xFbd4ee3E73744904C5a228262C74d3ed2C5Ec733;
    address internal constant EXPLOITER = 0x5227f603C1eE34CE3C06eFe6477003BDfCCB2f8c;
    bytes32 internal constant IMPLEMENTATION_SLOT = 0x360894a13ba1a3210667c828492db98dca3e2076cc3735a920a3ca505d382bbc;

    address internal spender = makeAddr("spender");
    address internal recipient = makeAddr("recipient");

    modifier onUpgradedMainnetFork() {
        string memory rpcUrl = vm.envOr("MAINNET_RPC_URL", string(""));
        if (bytes(rpcUrl).length == 0) {
            vm.skip(true);
        } else {
            vm.createSelectFork(rpcUrl);
            assertEq(address(uint160(uint256(vm.load(address(TOKEN), IMPLEMENTATION_SLOT)))), V2_IMPLEMENTATION);
            assertTrue(TOKEN.isFrozen(EXPLOITER), "exploiter not frozen on mainnet");
            _;
        }
    }

    function testApprovedAllowanceCannotBeSpent() public onUpgradedMainnetFork {
        uint256 balance = TOKEN.balanceOf(EXPLOITER);
        assertGt(balance, 0);

        // Approving still works while frozen...
        vm.prank(EXPLOITER);
        TOKEN.approve(spender, type(uint256).max);
        assertEq(TOKEN.allowance(EXPLOITER, spender), type(uint256).max);

        // ...but the spender can't pull any of it: not the full balance, not 1 wei
        vm.startPrank(spender);
        vm.expectRevert(abi.encodeWithSelector(CalderaTokenV2.AccountFrozen.selector, EXPLOITER));
        TOKEN.transferFrom(EXPLOITER, recipient, balance);
        vm.expectRevert(abi.encodeWithSelector(CalderaTokenV2.AccountFrozen.selector, EXPLOITER));
        TOKEN.transferFrom(EXPLOITER, recipient, 1);
        vm.stopPrank();

        // Nothing moved and the allowance wasn't consumed
        assertEq(TOKEN.balanceOf(EXPLOITER), balance);
        assertEq(TOKEN.balanceOf(recipient), 0);
        assertEq(TOKEN.allowance(EXPLOITER, spender), type(uint256).max);

        // Control: once unfrozen, the same allowance can be spent
        _unfreeze(EXPLOITER);
        vm.prank(spender);
        TOKEN.transferFrom(EXPLOITER, recipient, 1);
        assertEq(TOKEN.balanceOf(recipient), 1);
    }

    function testPermit2AllowanceCannotBeSpent() public onUpgradedMainnetFork {
        uint256 balance = TOKEN.balanceOf(EXPLOITER);

        // The usual DEX flow: approve Permit2 on the token, then grant a router an allowance in Permit2
        vm.startPrank(EXPLOITER);
        TOKEN.approve(address(PERMIT2), type(uint256).max);
        PERMIT2.approve(address(TOKEN), spender, type(uint160).max, uint48(block.timestamp + 1 days));
        vm.stopPrank();

        // Permit2 calls the token's transferFrom, which reverts with AccountFrozen; Permit2 reports that as
        // TRANSFER_FROM_FAILED (its own allowance errors would revert differently)
        vm.prank(spender);
        vm.expectRevert(bytes("TRANSFER_FROM_FAILED"));
        PERMIT2.transferFrom(EXPLOITER, recipient, uint160(balance), address(TOKEN));
        assertEq(TOKEN.balanceOf(EXPLOITER), balance);
        assertEq(TOKEN.balanceOf(recipient), 0);

        // Control: once unfrozen, the same Permit2 pull works
        _unfreeze(EXPLOITER);
        vm.prank(spender);
        PERMIT2.transferFrom(EXPLOITER, recipient, 1, address(TOKEN));
        assertEq(TOKEN.balanceOf(recipient), 1);
    }

    function testPermitSignatureAllowanceCannotBeSpent() public onUpgradedMainnetFork {
        // A fresh account we hold the key for, funded with ERA and frozen by the Safe
        (address holder, uint256 holderKey) = makeAddrAndKey("frozenHolder");
        vm.prank(OWNER_SAFE);
        TOKEN.transfer(holder, 1000 ether);
        vm.prank(OWNER_SAFE);
        TOKEN.freeze(holder);

        // A gasless EIP-2612 permit still sets the allowance...
        uint256 deadline = block.timestamp + 1 hours;
        bytes32 structHash = keccak256(
            abi.encode(
                keccak256("Permit(address owner,address spender,uint256 value,uint256 nonce,uint256 deadline)"),
                holder,
                spender,
                1000 ether,
                TOKEN.nonces(holder),
                deadline
            )
        );
        (uint8 v, bytes32 r, bytes32 s) =
            vm.sign(holderKey, keccak256(abi.encodePacked("\x19\x01", TOKEN.DOMAIN_SEPARATOR(), structHash)));
        vm.prank(spender);
        TOKEN.permit(holder, spender, 1000 ether, deadline, v, r, s);
        assertEq(TOKEN.allowance(holder, spender), 1000 ether);

        // ...but it can't be spent
        vm.prank(spender);
        vm.expectRevert(abi.encodeWithSelector(CalderaTokenV2.AccountFrozen.selector, holder));
        TOKEN.transferFrom(holder, recipient, 1000 ether);
        assertEq(TOKEN.balanceOf(holder), 1000 ether);

        // Control: once unfrozen, the permit allowance can be spent
        _unfreeze(holder);
        vm.prank(spender);
        TOKEN.transferFrom(holder, recipient, 1000 ether);
        assertEq(TOKEN.balanceOf(recipient), 1000 ether);
    }

    function testCannotBridgeOutThroughMetalayer() public onUpgradedMainnetFork {
        assertEq(METALAYER_HUB.token(), address(TOKEN));
        assertFalse(TOKEN.isFrozen(address(METALAYER_HUB)), "the hub itself must never be frozen");
        uint256 balance = TOKEN.balanceOf(EXPLOITER);
        uint256 hubBalance = TOKEN.balanceOf(address(METALAYER_HUB));
        uint256 locked = METALAYER_HUB.lockedBalance();
        bytes32 recipientOnArbitrum = bytes32(uint256(uint160(recipient)));
        // Pay the exact messaging fee: any overpayment is refunded to the hub, which can't receive ETH
        uint256 fee = IMetalayerRouter(METALAYER_HUB.metalayerRouter()).quoteDispatch(
            ARBITRUM_DOMAIN, METALAYER_HUB.metaERC20Addresses(ARBITRUM_DOMAIN), new ReadOperation[](0), "", 0, 200_000
        );
        vm.deal(EXPLOITER, 1 ether);

        // Bridging to Arbitrum: the hub pulls the tokens with transferFrom, which the freeze rejects
        vm.startPrank(EXPLOITER);
        TOKEN.approve(address(METALAYER_HUB), type(uint256).max);
        vm.expectRevert(abi.encodeWithSelector(CalderaTokenV2.AccountFrozen.selector, EXPLOITER));
        METALAYER_HUB.transferRemote{value: fee}(ARBITRUM_DOMAIN, recipientOnArbitrum, balance, 200_000, 0);
        vm.stopPrank();
        assertEq(TOKEN.balanceOf(EXPLOITER), balance);
        assertEq(TOKEN.balanceOf(address(METALAYER_HUB)), hubBalance);
        assertEq(METALAYER_HUB.lockedBalance(), locked);

        // Control: once unfrozen, the same bridge call locks the tokens in the hub
        _unfreeze(EXPLOITER);
        vm.prank(EXPLOITER);
        METALAYER_HUB.transferRemote{value: fee}(ARBITRUM_DOMAIN, recipientOnArbitrum, 1 ether, 200_000, 0);
        assertEq(TOKEN.balanceOf(address(METALAYER_HUB)), hubBalance + 1 ether);
        assertEq(METALAYER_HUB.lockedBalance(), locked + 1 ether);
    }

    /// @notice Executes every `upgrade/freeze-<address>.safe.json` file as the Safe and checks the result.
    function testFreezeSafeFiles() public onUpgradedMainnetFork {
        Vm.DirEntry[] memory entries = vm.readDir("upgrade");
        uint256 checked;
        for (uint256 i = 0; i < entries.length; i++) {
            string memory path = entries[i].path;
            if (entries[i].isDir || vm.indexOf(path, "/freeze-") == type(uint256).max) continue;
            _checkFreezeFile(path);
            checked++;
        }
        assertGt(checked, 0, "no freeze files found");
    }

    function _checkFreezeFile(string memory path) internal {
        // Exactly one call from the Safe to the token: freeze(target), with the target named in the file name
        string memory json = vm.readFile(path);
        assertEq(vm.parseJsonString(json, ".chainId"), "1");
        assertEq(vm.parseJsonAddress(json, ".meta.createdFromSafeAddress"), OWNER_SAFE);
        assertEq(vm.parseJsonAddress(json, ".transactions[0].to"), address(TOKEN));
        assertEq(vm.parseJsonString(json, ".transactions[0].value"), "0");
        assertFalse(vm.keyExistsJson(json, ".transactions[1]"));
        bytes memory data = vm.parseJsonBytes(json, ".transactions[0].data");
        assertEq(data.length, 36);
        address target;
        assembly {
            target := mload(add(data, 36))
        }
        assertEq(data, abi.encodeCall(CalderaTokenV2.freeze, (target)), string.concat("not a freeze call: ", path));
        assertTrue(vm.indexOf(path, vm.toString(target)) != type(uint256).max, "file name doesn't match target");
        // Files already executed on mainnet are checked as still frozen; others are executed as the Safe
        if (!TOKEN.isFrozen(target)) {
            uint256 balance = TOKEN.balanceOf(target);
            uint256 totalSupply = TOKEN.totalSupply();
            vm.record();
            vm.recordLogs();
            vm.prank(OWNER_SAFE);
            (bool success,) = address(TOKEN).call(data);
            assertTrue(success, string.concat("freeze reverted: ", path));

            // Only the target's frozen flag (mapping at slot 2) was written, with one Frozen(target) event
            (, bytes32[] memory writes) = vm.accesses(address(TOKEN));
            for (uint256 i = 0; i < writes.length; i++) {
                assertEq(writes[i], keccak256(abi.encode(target, uint256(2))), "unexpected storage write");
            }
            Vm.Log[] memory logs = vm.getRecordedLogs();
            assertEq(logs.length, 1);
            assertEq(logs[0].emitter, address(TOKEN));
            assertEq(logs[0].topics[0], CalderaTokenV2.Frozen.selector);
            assertEq(logs[0].topics[1], bytes32(uint256(uint160(target))));
            assertEq(TOKEN.balanceOf(target), balance);
            assertEq(TOKEN.totalSupply(), totalSupply);
        }
        assertTrue(TOKEN.isFrozen(target));

        // ERA it holds now, or receives later, can't leave
        vm.prank(OWNER_SAFE);
        TOKEN.transfer(target, 1 ether);
        vm.prank(target);
        vm.expectRevert(abi.encodeWithSelector(CalderaTokenV2.AccountFrozen.selector, target));
        TOKEN.transfer(recipient, 1);
        vm.prank(target);
        TOKEN.approve(spender, 1);
        vm.prank(spender);
        vm.expectRevert(abi.encodeWithSelector(CalderaTokenV2.AccountFrozen.selector, target));
        TOKEN.transferFrom(target, recipient, 1);
    }

    function _unfreeze(address account) internal {
        vm.prank(OWNER_SAFE);
        TOKEN.unfreeze(account);
    }
}
