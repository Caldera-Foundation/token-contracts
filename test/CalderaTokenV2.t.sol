// SPDX-License-Identifier: UNLICENSED
pragma solidity ^0.8.26;

import {Ownable} from "@openzeppelin/contracts/access/Ownable.sol";
import {Initializable} from "@openzeppelin/contracts-upgradeable/proxy/utils/Initializable.sol";
import {CalderaTokenV2} from "../src/CalderaTokenV2.sol";
import {CalderaTokenTest} from "./CalderaToken.t.sol";

/// @notice Runs every `CalderaTokenTest` test against a token upgraded to V2, plus freeze tests.
contract CalderaTokenV2Test is CalderaTokenTest {
    CalderaTokenV2 public tokenV2;

    address internal recipient = makeAddr("recipient");

    function setUp() public virtual override {
        super.setUp();
        CalderaTokenV2 implementation = new CalderaTokenV2();
        vm.prank(owner);
        token.upgradeToAndCall(address(implementation), "");
        tokenV2 = CalderaTokenV2(address(token));
    }

    function _freeze(address account) internal {
        vm.prank(owner);
        tokenV2.freeze(account);
    }

    function testNotFrozenByDefault() public view {
        assertFalse(tokenV2.isFrozen(airdropVault));
        assertFalse(tokenV2.isFrozen(deployer));
    }

    function testV2ImplementationCannotBeInitialized() public {
        CalderaTokenV2 implementation = new CalderaTokenV2();
        vm.expectRevert(Initializable.InvalidInitialization.selector);
        implementation.reinitialize("Caldera", "ERA", airdropVault, 1 ether, 0);
    }

    function testFreeze() public {
        vm.expectEmit(address(token));
        emit CalderaTokenV2.Frozen(airdropVault);
        _freeze(airdropVault);
        assertTrue(tokenV2.isFrozen(airdropVault));
    }

    function testUnfreeze() public {
        _freeze(airdropVault);
        vm.expectEmit(address(token));
        emit CalderaTokenV2.Unfrozen(airdropVault);
        vm.prank(owner);
        tokenV2.unfreeze(airdropVault);
        assertFalse(tokenV2.isFrozen(airdropVault));
    }

    function testFreezeOnlyOwner() public {
        vm.prank(address(0x1));
        vm.expectRevert(abi.encodeWithSelector(Ownable.OwnableUnauthorizedAccount.selector, address(0x1)));
        tokenV2.freeze(airdropVault);
    }

    function testUnfreezeOnlyOwner() public {
        _freeze(airdropVault);
        vm.prank(address(0x1));
        vm.expectRevert(abi.encodeWithSelector(Ownable.OwnableUnauthorizedAccount.selector, address(0x1)));
        tokenV2.unfreeze(airdropVault);
    }

    function testFrozenAccountCannotTransfer() public {
        _freeze(airdropVault);
        vm.prank(airdropVault);
        vm.expectRevert(abi.encodeWithSelector(CalderaTokenV2.AccountFrozen.selector, airdropVault));
        token.transfer(recipient, 1 ether);
    }

    function testFrozenAccountCannotBeTransferredFrom() public {
        vm.prank(airdropVault);
        token.approve(recipient, 1 ether);
        _freeze(airdropVault);
        vm.prank(recipient);
        vm.expectRevert(abi.encodeWithSelector(CalderaTokenV2.AccountFrozen.selector, airdropVault));
        token.transferFrom(airdropVault, recipient, 1 ether);
    }

    function testFrozenAccountCanReceive() public {
        _freeze(recipient);
        vm.prank(airdropVault);
        token.transfer(recipient, 1 ether);
        assertEq(token.balanceOf(recipient), 1 ether);
    }

    function testFrozenAccountCanApproveAndDelegate() public {
        _freeze(airdropVault);
        vm.startPrank(airdropVault);
        token.approve(recipient, 1 ether);
        token.delegate(airdropVault);
        assertEq(token.allowance(airdropVault, recipient), 1 ether);
        assertEq(token.getVotes(airdropVault), AIRDROP_SUPPLY);
    }

    function testFrozenSpenderCanUseOthersAllowance() public {
        vm.prank(deployer);
        token.approve(airdropVault, 1 ether);
        _freeze(airdropVault);
        vm.prank(airdropVault);
        token.transferFrom(deployer, recipient, 1 ether);
        assertEq(token.balanceOf(recipient), 1 ether);
    }

    function testMintToFrozenAccount() public {
        _freeze(recipient);
        vm.warp(block.timestamp + 365 days);
        vm.prank(owner);
        token.mint(recipient, 1 ether);
        assertEq(token.balanceOf(recipient), 1 ether);
    }

    function testFreezingZeroAddressBlocksMints() public {
        _freeze(address(0));
        vm.warp(block.timestamp + 365 days);
        vm.prank(owner);
        vm.expectRevert(abi.encodeWithSelector(CalderaTokenV2.AccountFrozen.selector, address(0)));
        token.mint(owner, 1 ether);
    }

    function testFreezeDoesNotAffectOtherAccounts() public {
        _freeze(airdropVault);
        vm.prank(deployer);
        token.transfer(recipient, 1 ether);
        assertEq(token.balanceOf(recipient), 1 ether);
    }

    function testUnfreezeRestoresTransfers() public {
        _freeze(airdropVault);
        vm.prank(owner);
        tokenV2.unfreeze(airdropVault);
        vm.prank(airdropVault);
        token.transfer(recipient, 1 ether);
        assertEq(token.balanceOf(recipient), 1 ether);
    }

    function testTransferUpdatesBalancesAndVotesOnce() public {
        vm.prank(airdropVault);
        token.delegate(airdropVault);
        vm.prank(recipient);
        token.delegate(recipient);

        vm.prank(airdropVault);
        token.transfer(recipient, 1 ether);

        assertEq(token.balanceOf(recipient), 1 ether);
        assertEq(token.balanceOf(airdropVault), AIRDROP_SUPPLY - 1 ether);
        assertEq(token.getVotes(recipient), 1 ether);
        assertEq(token.getVotes(airdropVault), AIRDROP_SUPPLY - 1 ether);
        assertEq(token.totalSupply(), INITIAL_SUPPLY);
    }
}
