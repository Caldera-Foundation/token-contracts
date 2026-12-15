// SPDX-License-Identifier: UNLICENSED
pragma solidity ^0.8.26;

import {Ownable} from "@openzeppelin/contracts/access/Ownable.sol";
import {ERC1967Utils} from "@openzeppelin/contracts/proxy/ERC1967/ERC1967Utils.sol";
import {IERC20} from "@openzeppelin/contracts/token/ERC20/IERC20.sol";
import {Initializable} from "@openzeppelin/contracts-upgradeable/proxy/utils/Initializable.sol";
import {CalderaTokenV2} from "../src/CalderaTokenV2.sol";
import {CalderaTokenV3} from "../src/CalderaTokenV3.sol";
import {CalderaTokenV2Test} from "./CalderaTokenV2.t.sol";

/// @notice Runs every `CalderaTokenTest` and `CalderaTokenV2Test` test against a token upgraded to V3
///         (placeholder -> V1 -> V2 -> V3, as on mainnet), plus `transferFrozenBalance` tests.
contract CalderaTokenV3Test is CalderaTokenV2Test {
    CalderaTokenV3 public tokenV3;
    address internal v2Implementation;

    address internal treasury = makeAddr("treasury");

    function setUp() public override {
        super.setUp();
        v2Implementation = _implementation();
        CalderaTokenV3 implementation = new CalderaTokenV3();
        vm.prank(owner);
        token.upgradeToAndCall(address(implementation), "");
        tokenV3 = CalderaTokenV3(address(token));
    }

    function _implementation() internal view returns (address) {
        return address(uint160(uint256(vm.load(address(token), ERC1967Utils.IMPLEMENTATION_SLOT))));
    }

    function _seize(address account, address to) internal {
        vm.prank(owner);
        tokenV3.transferFrozenBalance(account, to);
    }

    // Upgrade

    function testV3ImplementationCannotBeInitialized() public {
        CalderaTokenV3 implementation = new CalderaTokenV3();
        vm.expectRevert(Initializable.InvalidInitialization.selector);
        implementation.reinitialize("Caldera", "ERA", airdropVault, 1 ether, 0);
    }

    function testV3KeepsV2StorageLayout() public {
        _freeze(airdropVault);
        // `isFrozen` is still the mapping at slot 2, where V2 put it
        bytes32 slot = keccak256(abi.encode(airdropVault, uint256(2)));
        assertEq(uint256(vm.load(address(token), slot)), 1);
    }

    function testFreezeUnderV2IsKeptAfterUpgradeToV3() public {
        vm.startPrank(owner);
        token.upgradeToAndCall(v2Implementation, "");
        CalderaTokenV2(address(token)).freeze(airdropVault);
        token.upgradeToAndCall(address(new CalderaTokenV3()), "");
        vm.stopPrank();

        assertTrue(tokenV3.isFrozen(airdropVault));
        _seize(airdropVault, treasury);
        assertEq(token.balanceOf(treasury), AIRDROP_SUPPLY);
    }

    function testRollbackToV2KeepsBalancesAndFreezes() public {
        _freeze(airdropVault);
        _seize(airdropVault, treasury);
        vm.prank(owner);
        token.upgradeToAndCall(v2Implementation, "");

        assertEq(token.balanceOf(treasury), AIRDROP_SUPPLY);
        assertTrue(tokenV3.isFrozen(airdropVault));
        assertEq(token.totalSupply(), INITIAL_SUPPLY);
    }

    // transferFrozenBalance: success

    function testTransferFrozenBalanceMovesWholeBalance() public {
        _freeze(airdropVault);
        _seize(airdropVault, treasury);
        assertEq(token.balanceOf(airdropVault), 0);
        assertEq(token.balanceOf(treasury), AIRDROP_SUPPLY);
        assertEq(token.totalSupply(), INITIAL_SUPPLY);
    }

    function testTransferFrozenBalanceEmitsEvents() public {
        _freeze(airdropVault);
        vm.expectEmit(address(token));
        emit IERC20.Transfer(airdropVault, treasury, AIRDROP_SUPPLY);
        vm.expectEmit(address(token));
        emit CalderaTokenV3.FrozenBalanceTransferred(airdropVault, treasury, AIRDROP_SUPPLY);
        _seize(airdropVault, treasury);
    }

    function testTransferFrozenBalanceMovesVotes() public {
        vm.prank(airdropVault);
        token.delegate(airdropVault);
        vm.prank(treasury);
        token.delegate(treasury);
        assertEq(token.getVotes(airdropVault), AIRDROP_SUPPLY);
        _freeze(airdropVault);
        _seize(airdropVault, treasury);
        assertEq(token.getVotes(airdropVault), 0);
        assertEq(token.getVotes(treasury), AIRDROP_SUPPLY);
    }

    function testAccountStaysFrozenAfterTransfer() public {
        _freeze(airdropVault);
        _seize(airdropVault, treasury);
        assertTrue(tokenV3.isFrozen(airdropVault));

        vm.prank(deployer);
        token.transfer(airdropVault, 1 ether);
        vm.prank(airdropVault);
        vm.expectRevert(abi.encodeWithSelector(CalderaTokenV2.AccountFrozen.selector, airdropVault));
        token.transfer(recipient, 1 ether);
    }

    function testTransferFrozenBalanceIgnoresAllowance() public {
        _freeze(airdropVault);
        assertEq(token.allowance(airdropVault, owner), 0);
        _seize(airdropVault, treasury);
        assertEq(token.balanceOf(treasury), AIRDROP_SUPPLY);
    }

    function testTransferFrozenBalanceToFrozenRecipient() public {
        _freeze(airdropVault);
        _freeze(treasury);
        _seize(airdropVault, treasury);
        assertEq(token.balanceOf(treasury), AIRDROP_SUPPLY);
    }

    function testTransferFrozenBalanceOfEmptyAccount() public {
        address empty = makeAddr("empty");
        _freeze(empty);
        vm.expectEmit(address(token));
        emit CalderaTokenV3.FrozenBalanceTransferred(empty, treasury, 0);
        _seize(empty, treasury);
        assertEq(token.balanceOf(treasury), 0);
    }

    function testCanUnfreezeAfterTransfer() public {
        _freeze(airdropVault);
        _seize(airdropVault, treasury);
        vm.prank(owner);
        tokenV3.unfreeze(airdropVault);
        vm.prank(deployer);
        token.transfer(airdropVault, 1 ether);
        vm.prank(airdropVault);
        token.transfer(recipient, 1 ether);
        assertEq(token.balanceOf(recipient), 1 ether);
    }

    function testFuzzTransferFrozenBalance(uint256 amount, address to) public {
        address holder = makeAddr("holder");
        vm.assume(to != address(0) && to != holder);
        amount = bound(amount, 0, LOCKED_SUPPLY);
        vm.prank(deployer);
        token.transfer(holder, amount);
        uint256 toBefore = token.balanceOf(to);
        _freeze(holder);

        _seize(holder, to);

        assertEq(token.balanceOf(holder), 0);
        assertEq(token.balanceOf(to), toBefore + amount);
        assertEq(token.totalSupply(), INITIAL_SUPPLY);
    }

    // transferFrozenBalance: reverts

    function testTransferFrozenBalanceRevertsIfNotFrozen() public {
        vm.prank(owner);
        vm.expectRevert(abi.encodeWithSelector(CalderaTokenV3.AccountNotFrozen.selector, airdropVault));
        tokenV3.transferFrozenBalance(airdropVault, treasury);
    }

    function testTransferFrozenBalanceRevertsIfUnfrozen() public {
        _freeze(airdropVault);
        vm.prank(owner);
        tokenV3.unfreeze(airdropVault);
        vm.prank(owner);
        vm.expectRevert(abi.encodeWithSelector(CalderaTokenV3.AccountNotFrozen.selector, airdropVault));
        tokenV3.transferFrozenBalance(airdropVault, treasury);
    }

    function testTransferFrozenBalanceRevertsFromZeroAddress() public {
        _freeze(address(0));
        vm.prank(owner);
        vm.expectRevert(abi.encodeWithSelector(CalderaTokenV3.AccountNotFrozen.selector, address(0)));
        tokenV3.transferFrozenBalance(address(0), treasury);
    }

    function testTransferFrozenBalanceRevertsToZeroAddress() public {
        _freeze(airdropVault);
        vm.prank(owner);
        vm.expectRevert(abi.encodeWithSelector(CalderaTokenV3.InvalidRecipient.selector, address(0)));
        tokenV3.transferFrozenBalance(airdropVault, address(0));
    }

    function testTransferFrozenBalanceRevertsToSelf() public {
        _freeze(airdropVault);
        vm.prank(owner);
        vm.expectRevert(abi.encodeWithSelector(CalderaTokenV3.InvalidRecipient.selector, airdropVault));
        tokenV3.transferFrozenBalance(airdropVault, airdropVault);
    }

    function testFuzzTransferFrozenBalanceOnlyOwner(address caller) public {
        vm.assume(caller != owner);
        _freeze(airdropVault);
        vm.prank(caller);
        vm.expectRevert(abi.encodeWithSelector(Ownable.OwnableUnauthorizedAccount.selector, caller));
        tokenV3.transferFrozenBalance(airdropVault, caller);
    }

    function testTransferFrozenBalanceRevertsAfterRenounce() public {
        _freeze(airdropVault);
        vm.prank(owner);
        token.renounceOwnership();
        vm.prank(owner);
        vm.expectRevert(abi.encodeWithSelector(Ownable.OwnableUnauthorizedAccount.selector, owner));
        tokenV3.transferFrozenBalance(airdropVault, treasury);
    }
}
