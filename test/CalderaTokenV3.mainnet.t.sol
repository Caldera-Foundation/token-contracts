// SPDX-License-Identifier: UNLICENSED
pragma solidity ^0.8.26;

import {ERC1967Utils} from "@openzeppelin/contracts/proxy/ERC1967/ERC1967Utils.sol";
import {Test} from "forge-std/Test.sol";
import {CalderaTokenV2} from "../src/CalderaTokenV2.sol";
import {CalderaTokenV3} from "../src/CalderaTokenV3.sol";
import {SafeTxFile, SafeTxHash} from "../script/SafeTxBuilder.sol";
import {OWNER_SAFE} from "../script/UpgradeToV2.s.sol";
import {
    CALDERA_TOKEN_V3_SALT,
    DEFAULT_FROZEN_ACCOUNT,
    ROLLBACK_V2_SAFE_TX_PATH,
    TRANSFER_FROZEN_SAFE_TX_PATH,
    UPGRADE_V3_SAFE_TX_PATH,
    V2_IMPLEMENTATION,
    decodeTransferFrozenCalldata,
    v3Implementation
} from "../script/UpgradeToV3.s.sol";

interface ISafe {
    function nonce() external view returns (uint256);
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
}

/// @notice Upgrades the live ERA token from V2 to V3 on a mainnet fork by executing the exact transactions in
///         `upgrade/*.safe.json` as the owner Safe, against the implementation at its deterministic address
///         (deployed the same way as `script/UpgradeToV3.s.sol`, unless already on mainnet). Checks that state
///         is untouched, that the frozen balance moves, and that rollback works. Skipped unless
///         `MAINNET_RPC_URL` is set. Forks the latest block; once V3 is live, pin it to the last V2 block
///         as was done for `CalderaTokenV2MainnetTest`.
contract CalderaTokenV3MainnetTest is Test {
    CalderaTokenV3 internal constant TOKEN = CalderaTokenV3(0xE2AD0BF751834f2fbdC62A41014f84d67cA1de2A);

    // Deployer, owner Safe, the frozen account and a few holders seen in recent transfers
    address[] internal holders = [
        0x0f6fB700cbA98E1244A50C075d94B3365536404c,
        0xf001A29287d960e4cBDdb5ebbe8289a1a5CDBf3A,
        DEFAULT_FROZEN_ACCOUNT,
        0xf89d7b9c864f589bbF53a82105107622B35EaA40,
        0x572De714a42a2cf8A6Edc4574c6Ef764eB2344F1,
        0xED9Ab5BC05A0152B9dC2f7902e8369Af7bC18771
    ];

    address internal owner;
    CalderaTokenV3 internal implementation;

    modifier onMainnetFork() {
        string memory rpcUrl = vm.envOr("MAINNET_RPC_URL", string(""));
        if (bytes(rpcUrl).length == 0) {
            vm.skip(true);
        } else {
            vm.createSelectFork(rpcUrl);
            owner = TOKEN.owner();
            implementation = CalderaTokenV3(_deployImplementation());
            _;
        }
    }

    /// @dev Same CREATE2 deployment as the script; skipped if the implementation is already on mainnet.
    function _deployImplementation() internal returns (address deployed) {
        deployed = v3Implementation();
        if (deployed.code.length == 0) {
            (bool success,) =
                CREATE2_FACTORY.call(abi.encodePacked(CALDERA_TOKEN_V3_SALT, type(CalderaTokenV3).creationCode));
            require(success && deployed.code.length > 0, "CREATE2 deployment failed");
        }
    }

    /// @dev Executes the transaction from a Safe Transaction Builder file as the token owner.
    function _executeSafeTx(string memory path) internal {
        (address to, bytes memory data) = SafeTxFile.read(path, OWNER_SAFE);
        vm.prank(owner);
        (bool success,) = to.call(data);
        assertTrue(success, string.concat("Safe transaction reverted: ", path));
    }

    function _implementationSlot() internal view returns (address) {
        return address(uint160(uint256(vm.load(address(TOKEN), ERC1967Utils.IMPLEMENTATION_SLOT))));
    }

    function _upgrade() internal {
        _executeSafeTx(UPGRADE_V3_SAFE_TX_PATH);
    }

    function testSafeFilesTargetLiveDeployment() public onMainnetFork {
        assertEq(owner, OWNER_SAFE, "token owner changed");
        assertEq(TOKEN.pendingOwner(), address(0), "ownership transfer pending");
        assertEq(_implementationSlot(), V2_IMPLEMENTATION, "proxy is not on V2; update the baseline");
        assertTrue(TOKEN.isFrozen(DEFAULT_FROZEN_ACCOUNT), "default frozen account is not frozen");
    }

    function testImplementationCodeIsThisBuild() public onMainnetFork {
        // Redeploy at the same address (so the UUPS `__self` immutable matches) and require identical runtime
        // code. With CREATE2 this holds even if someone else deployed it, since the address commits to the code.
        bytes memory onchain = address(implementation).code;
        deployCodeTo("CalderaTokenV3.sol:CalderaTokenV3", address(implementation));
        assertEq(keccak256(address(implementation).code), keccak256(onchain), "bytecode differs from this build");
    }

    function testLocalSafeHashMatchesSafe() public onMainnetFork {
        (address to, bytes memory data) = SafeTxFile.read(UPGRADE_V3_SAFE_TX_PATH, OWNER_SAFE);
        uint256 nonce = ISafe(OWNER_SAFE).nonce();
        bytes32 fromSafe = ISafe(OWNER_SAFE).getTransactionHash(to, 0, data, 0, 0, 0, 0, address(0), address(0), nonce);
        assertEq(SafeTxHash.safeTxHash(block.chainid, OWNER_SAFE, to, data, nonce), fromSafe);
    }

    function testUpgradeOnlyChangesImplementationSlot() public onMainnetFork {
        vm.record();
        _upgrade();
        (, bytes32[] memory writes) = vm.accesses(address(TOKEN));
        for (uint256 i = 0; i < writes.length; i++) {
            assertEq(writes[i], ERC1967Utils.IMPLEMENTATION_SLOT, "upgrade wrote to an unexpected slot");
        }
        assertEq(_implementationSlot(), address(implementation));
    }

    function testUpgradePreservesState() public onMainnetFork {
        string memory name = TOKEN.name();
        uint256 totalSupply = TOKEN.totalSupply();
        uint256 mintCapBips = TOKEN.mintCapBips();
        uint256 nextMint = TOKEN.nextMint();
        address pendingOwner = TOKEN.pendingOwner();
        bytes32 domainSeparator = TOKEN.DOMAIN_SEPARATOR();
        uint256[] memory balances = new uint256[](holders.length);
        uint256[] memory votes = new uint256[](holders.length);
        bool[] memory frozen = new bool[](holders.length);
        for (uint256 i = 0; i < holders.length; i++) {
            balances[i] = TOKEN.balanceOf(holders[i]);
            votes[i] = TOKEN.getVotes(holders[i]);
            frozen[i] = TOKEN.isFrozen(holders[i]);
        }

        _upgrade();

        assertEq(TOKEN.name(), name);
        assertEq(TOKEN.totalSupply(), totalSupply);
        assertEq(TOKEN.owner(), owner);
        assertEq(TOKEN.pendingOwner(), pendingOwner);
        assertEq(TOKEN.mintCapBips(), mintCapBips);
        assertEq(TOKEN.nextMint(), nextMint);
        assertEq(TOKEN.DOMAIN_SEPARATOR(), domainSeparator);
        for (uint256 i = 0; i < holders.length; i++) {
            assertEq(TOKEN.balanceOf(holders[i]), balances[i]);
            assertEq(TOKEN.getVotes(holders[i]), votes[i]);
            assertEq(TOKEN.isFrozen(holders[i]), frozen[i]);
        }
    }

    /// @dev Replays `transfer-frozen-balance.safe.json` when it exists; otherwise moves the default account's
    ///      balance to a dummy recipient.
    function testTransferFrozenBalanceAfterUpgrade() public onMainnetFork {
        _upgrade();
        address account = DEFAULT_FROZEN_ACCOUNT;
        address recipient = makeAddr("recipient");
        bool fromFile = vm.exists(TRANSFER_FROZEN_SAFE_TX_PATH);
        if (fromFile) {
            (, bytes memory data) = SafeTxFile.read(TRANSFER_FROZEN_SAFE_TX_PATH, OWNER_SAFE);
            (account, recipient) = decodeTransferFrozenCalldata(data);
        }
        assertTrue(TOKEN.isFrozen(account), "account in the transfer is not frozen on mainnet");
        uint256 amount = TOKEN.balanceOf(account);
        uint256 recipientBefore = TOKEN.balanceOf(recipient);
        uint256 totalSupply = TOKEN.totalSupply();
        assertGt(amount, 0, "frozen account has no balance");

        if (fromFile) {
            _executeSafeTx(TRANSFER_FROZEN_SAFE_TX_PATH);
        } else {
            vm.prank(owner);
            TOKEN.transferFrozenBalance(account, recipient);
        }

        assertEq(TOKEN.balanceOf(account), 0);
        assertEq(TOKEN.balanceOf(recipient), recipientBefore + amount);
        assertEq(TOKEN.totalSupply(), totalSupply);
        assertTrue(TOKEN.isFrozen(account));
    }

    function testRollbackToV2PreservesState() public onMainnetFork {
        address recipient = makeAddr("recipient");
        uint256 amount = TOKEN.balanceOf(DEFAULT_FROZEN_ACCOUNT);
        _upgrade();
        vm.prank(owner);
        TOKEN.transferFrozenBalance(DEFAULT_FROZEN_ACCOUNT, recipient);

        _executeSafeTx(ROLLBACK_V2_SAFE_TX_PATH);
        assertEq(_implementationSlot(), V2_IMPLEMENTATION);
        assertEq(TOKEN.balanceOf(recipient), amount);
        assertTrue(TOKEN.isFrozen(DEFAULT_FROZEN_ACCOUNT));
        assertEq(TOKEN.owner(), owner);

        // V2 has no transferFrozenBalance...
        vm.prank(owner);
        (bool success,) =
            address(TOKEN).call(abi.encodeCall(CalderaTokenV3.transferFrozenBalance, (DEFAULT_FROZEN_ACCOUNT, owner)));
        assertFalse(success);
        // ...and freezing still works
        vm.prank(DEFAULT_FROZEN_ACCOUNT);
        vm.expectRevert(abi.encodeWithSelector(CalderaTokenV2.AccountFrozen.selector, DEFAULT_FROZEN_ACCOUNT));
        TOKEN.transfer(owner, 0);
    }
}
