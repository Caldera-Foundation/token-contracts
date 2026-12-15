// SPDX-License-Identifier: UNLICENSED
pragma solidity ^0.8.26;

import {Ownable} from "@openzeppelin/contracts/access/Ownable.sol";
import {ERC1967Proxy} from "@openzeppelin/contracts/proxy/ERC1967/ERC1967Proxy.sol";
import {Initializable} from "@openzeppelin/contracts-upgradeable/proxy/utils/Initializable.sol";
import {UUPSUpgradeable} from "@openzeppelin/contracts-upgradeable/proxy/utils/UUPSUpgradeable.sol";
import {Test} from "forge-std/Test.sol";
import {CalderaToken, CalderaTokenPlaceholder} from "../src/CalderaToken.sol";

contract CalderaTokenTest is Test {
    CalderaToken public token;

    address internal owner = makeAddr("owner");
    address internal airdropVault = makeAddr("airdropVault");
    // Receives `lockedSupply`, which `reinitialize` mints to `tx.origin`
    address internal deployer = makeAddr("deployer");

    uint256 internal constant AIRDROP_SUPPLY = 175_000_000 ether;
    uint256 internal constant LOCKED_SUPPLY = 825_000_000 ether;
    uint256 internal constant INITIAL_SUPPLY = AIRDROP_SUPPLY + LOCKED_SUPPLY;

    function setUp() public virtual {
        token = _deploy(AIRDROP_SUPPLY, LOCKED_SUPPLY);
    }

    /// @dev Same flow as the mainnet deployment: a proxy initialized with the placeholder, then
    ///      upgraded to `CalderaToken` and reinitialized in a single `upgradeToAndCall`.
    function _deploy(uint256 airdropSupply, uint256 lockedSupply) internal returns (CalderaToken) {
        address proxy = _deployPlaceholderProxy();
        CalderaToken implementation = new CalderaToken();
        vm.prank(owner, deployer);
        UUPSUpgradeable(proxy).upgradeToAndCall(
            address(implementation),
            abi.encodeCall(CalderaToken.reinitialize, ("Caldera", "ERA", airdropVault, airdropSupply, lockedSupply))
        );
        return CalderaToken(proxy);
    }

    function _deployPlaceholderProxy() internal returns (address) {
        CalderaTokenPlaceholder placeholder = new CalderaTokenPlaceholder();
        return
            address(new ERC1967Proxy(address(placeholder), abi.encodeCall(CalderaTokenPlaceholder.initialize, (owner))));
    }

    // Initialization

    function testInitialSupply() public view {
        assertEq(token.totalSupply(), INITIAL_SUPPLY);
        assertEq(token.balanceOf(airdropVault), AIRDROP_SUPPLY);
        assertEq(token.balanceOf(deployer), LOCKED_SUPPLY);
    }

    function testMetadata() public view {
        assertEq(token.name(), "Caldera");
        assertEq(token.symbol(), "ERA");
        assertEq(token.decimals(), 18);
    }

    function testInitialState() public view {
        assertEq(token.owner(), owner);
        assertEq(token.pendingOwner(), address(0));
        assertEq(token.mintCapBips(), 500);
        assertEq(token.nextMint(), block.timestamp + 365 days);
    }

    function testConstants() public view {
        assertEq(token.MAX_SUPPLY(), 10_000_000_000 ether);
        assertEq(token.INITIAL_MINT_CAP_BIPS(), 500);
        assertEq(token.MINIMUM_MINT_INTERVAL(), 365 days);
    }

    function testReinitializeWithExcessiveSupply() public {
        address proxy = _deployPlaceholderProxy();
        CalderaToken implementation = new CalderaToken();
        vm.prank(owner);
        vm.expectRevert(CalderaToken.SupplyCapExceeded.selector);
        UUPSUpgradeable(proxy).upgradeToAndCall(
            address(implementation),
            abi.encodeCall(
                CalderaToken.reinitialize, ("Caldera", "ERA", airdropVault, 5_000_000_001 ether, 5_000_000_000 ether)
            )
        );
    }

    function testCannotReinitializeTwice() public {
        vm.expectRevert(Initializable.InvalidInitialization.selector);
        token.reinitialize("Caldera", "ERA", airdropVault, 1 ether, 0);
    }

    function testImplementationCannotBeInitialized() public {
        CalderaToken implementation = new CalderaToken();
        vm.expectRevert(Initializable.InvalidInitialization.selector);
        implementation.reinitialize("Caldera", "ERA", airdropVault, 1 ether, 0);
    }

    // Upgrades

    function testUpgradeOnlyOwner() public {
        CalderaToken newImplementation = new CalderaToken();
        vm.prank(address(0x1));
        vm.expectRevert(abi.encodeWithSelector(Ownable.OwnableUnauthorizedAccount.selector, address(0x1)));
        token.upgradeToAndCall(address(newImplementation), "");
    }

    function testUpgradeByOwner() public {
        CalderaToken newImplementation = new CalderaToken();
        vm.prank(owner);
        token.upgradeToAndCall(address(newImplementation), "");
        assertEq(token.totalSupply(), INITIAL_SUPPLY);
        assertEq(token.owner(), owner);
    }

    // Two-step ownership

    function testTransferOwnershipIsTwoStep() public {
        address newOwner = makeAddr("newOwner");
        vm.prank(owner);
        token.transferOwnership(newOwner);
        assertEq(token.owner(), owner, "owner should not change until accepted");
        assertEq(token.pendingOwner(), newOwner);

        vm.prank(newOwner);
        token.acceptOwnership();
        assertEq(token.owner(), newOwner);
        assertEq(token.pendingOwner(), address(0));
    }

    function testAcceptOwnershipOnlyPendingOwner() public {
        vm.prank(owner);
        token.transferOwnership(makeAddr("newOwner"));
        vm.prank(address(0x1));
        vm.expectRevert(abi.encodeWithSelector(Ownable.OwnableUnauthorizedAccount.selector, address(0x1)));
        token.acceptOwnership();
    }

    // Minting

    function testMint() public {
        vm.warp(block.timestamp + 365 days);
        vm.prank(owner);
        token.mint(owner, INITIAL_SUPPLY / 20);
        assertEq(token.totalSupply(), INITIAL_SUPPLY + INITIAL_SUPPLY / 20);
        assertEq(token.balanceOf(owner), INITIAL_SUPPLY / 20);
        assertEq(token.nextMint(), block.timestamp + 365 days);
    }

    function testMintFailBeforeInterval() public {
        vm.warp(block.timestamp + 365 days - 1);
        vm.prank(owner);
        vm.expectRevert(CalderaToken.MintPeriodNotStarted.selector);
        token.mint(owner, 1);
    }

    function testMintFailTwiceInOneInterval() public {
        vm.warp(block.timestamp + 365 days);
        vm.startPrank(owner);
        token.mint(owner, 1);
        vm.expectRevert(CalderaToken.MintPeriodNotStarted.selector);
        token.mint(owner, 1);
    }

    function testMintFailExceedsCap() public {
        vm.warp(block.timestamp + 365 days);
        vm.prank(owner);
        vm.expectRevert(CalderaToken.MintCapExceeded.selector);
        token.mint(owner, INITIAL_SUPPLY / 20 + 1);
    }

    function testMintFailNonOwner() public {
        vm.warp(block.timestamp + 365 days);
        vm.prank(address(0x1));
        vm.expectRevert(abi.encodeWithSelector(Ownable.OwnableUnauthorizedAccount.selector, address(0x1)));
        token.mint(address(0x1), 1);
    }

    function testMaxSupplyCap() public {
        vm.startPrank(owner);
        uint256 maxSupply = token.MAX_SUPPLY();

        // Mint the full allowance every year until the next one would pass the max supply
        uint256 amount;
        while (true) {
            vm.warp(block.timestamp + 365 days);
            amount = (token.totalSupply() * token.mintCapBips()) / 10000;
            if (token.totalSupply() + amount > maxSupply) break;
            token.mint(owner, amount);
        }

        vm.expectRevert(CalderaToken.SupplyCapExceeded.selector);
        token.mint(owner, amount);

        token.mint(owner, maxSupply - token.totalSupply());
        assertEq(token.totalSupply(), maxSupply);

        vm.warp(block.timestamp + 365 days);
        vm.expectRevert(CalderaToken.SupplyCapExceeded.selector);
        token.mint(owner, 1);
    }

    // Mint cap

    function testLowerMintCap() public {
        vm.expectEmit(address(token));
        emit CalderaToken.MintCapLowered(500, 250);
        vm.prank(owner);
        token.lowerMintCap(250);
        assertEq(token.mintCapBips(), 250);

        vm.warp(block.timestamp + 365 days);
        vm.prank(owner);
        vm.expectRevert(CalderaToken.MintCapExceeded.selector);
        token.mint(owner, INITIAL_SUPPLY / 40 + 1);
    }

    function testLowerMintCapTooHigh() public {
        vm.prank(owner);
        vm.expectRevert(CalderaToken.MintCapTooHigh.selector);
        token.lowerMintCap(501);
    }

    function testLowerMintCapOnlyOwner() public {
        vm.prank(address(0x1));
        vm.expectRevert(abi.encodeWithSelector(Ownable.OwnableUnauthorizedAccount.selector, address(0x1)));
        token.lowerMintCap(250);
    }

    // Votes and permit

    function testDelegateVotes() public {
        assertEq(token.getVotes(airdropVault), 0, "votes require delegation");
        vm.prank(airdropVault);
        token.delegate(airdropVault);
        assertEq(token.getVotes(airdropVault), AIRDROP_SUPPLY);
    }

    function testPermit() public {
        (address signer, uint256 signerKey) = makeAddrAndKey("signer");
        address spender = makeAddr("spender");
        uint256 deadline = block.timestamp + 1 hours;

        bytes32 structHash = keccak256(
            abi.encode(
                keccak256("Permit(address owner,address spender,uint256 value,uint256 nonce,uint256 deadline)"),
                signer,
                spender,
                1 ether,
                token.nonces(signer),
                deadline
            )
        );
        bytes32 digest = keccak256(abi.encodePacked("\x19\x01", token.DOMAIN_SEPARATOR(), structHash));
        (uint8 v, bytes32 r, bytes32 s) = vm.sign(signerKey, digest);

        token.permit(signer, spender, 1 ether, deadline, v, r, s);
        assertEq(token.allowance(signer, spender), 1 ether);
        assertEq(token.nonces(signer), 1);
    }
}
