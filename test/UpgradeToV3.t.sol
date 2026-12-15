// SPDX-License-Identifier: UNLICENSED
pragma solidity ^0.8.26;

import {Test} from "forge-std/Test.sol";
import {CalderaTokenV3} from "../src/CalderaTokenV3.sol";
import {SafeTxFile, SafeTxHash} from "../script/SafeTxBuilder.sol";
import {OWNER_SAFE, TOKEN, UPGRADE_SAFE_TX_PATH as UPGRADE_V2_SAFE_TX_PATH} from "../script/UpgradeToV2.s.sol";
import {
    CALDERA_TOKEN_V3_SALT,
    ROLLBACK_V2_SAFE_TX_PATH,
    TRANSFER_FROZEN_SAFE_TX_PATH,
    UPGRADE_V3_SAFE_TX_PATH,
    V2_IMPLEMENTATION,
    decodeTransferFrozenCalldata,
    transferFrozenCalldata,
    upgradeCalldata,
    v3Implementation
} from "../script/UpgradeToV3.s.sol";

/// @notice Checks that the V3 Safe transaction files match the current build, and that the helpers the
///         script relies on (CREATE2 address, Safe hashes, calldata decoding) are right. If a file check
///         fails after a code change, regenerate the files with `script/UpgradeToV3.s.sol`
///         (see `upgrade/UPGRADE-TO-V3.md`).
contract UpgradeToV3SafeFilesTest is Test {
    function testUpgradeFileTargetsCurrentBuild() public view {
        (address to, bytes memory data) = SafeTxFile.read(UPGRADE_V3_SAFE_TX_PATH, OWNER_SAFE);
        assertEq(to, TOKEN);
        assertEq(data, upgradeCalldata(v3Implementation()));
    }

    function testRollbackFileTargetsV2() public view {
        (address to, bytes memory data) = SafeTxFile.read(ROLLBACK_V2_SAFE_TX_PATH, OWNER_SAFE);
        assertEq(to, TOKEN);
        assertEq(data, upgradeCalldata(V2_IMPLEMENTATION));
    }

    /// @dev The transfer file only exists once the script ran with `RECIPIENT`. Whether `account` is
    ///      frozen on mainnet is checked by `CalderaTokenV3MainnetTest`.
    function testTransferFileIfPresent() public {
        if (!vm.exists(TRANSFER_FROZEN_SAFE_TX_PATH)) return;
        (address to, bytes memory data) = SafeTxFile.read(TRANSFER_FROZEN_SAFE_TX_PATH, OWNER_SAFE);
        assertEq(to, TOKEN);
        (address account, address recipient) = decodeTransferFrozenCalldata(data);
        assertTrue(account != address(0), "zero frozen account");
        assertTrue(recipient != address(0) && recipient != account, "bad recipient");
    }

    function testV3ImplementationMatchesForgeCreate2() public pure {
        assertEq(
            v3Implementation(),
            vm.computeCreate2Address(CALDERA_TOKEN_V3_SALT, keccak256(type(CalderaTokenV3).creationCode))
        );
    }

    function testFuzzDecodeTransferFrozenCalldata(address account, address recipient) public pure {
        (address a, address r) = decodeTransferFrozenCalldata(transferFrozenCalldata(account, recipient));
        assertEq(a, account);
        assertEq(r, recipient);
    }

    function testDecodeRejectsOtherCalls() public {
        vm.expectRevert("not a transferFrozenBalance call");
        this.decode(upgradeCalldata(V2_IMPLEMENTATION));
    }

    function testDecodeRejectsDirtyAddressBits() public {
        bytes memory data = transferFrozenCalldata(address(1), address(2));
        data[4] = 0x01; // set a bit in the padding above `account`
        vm.expectRevert("non-canonical calldata");
        this.decode(data);
    }

    function decode(bytes memory data) external pure returns (address, address) {
        return decodeTransferFrozenCalldata(data);
    }

    /// @dev Known answer: the hashes published in `upgrade/README.md` for the V2 upgrade, which the Safe
    ///      itself returned and signers matched on their devices before it executed at nonce 22.
    function testLocalSafeHashesMatchPublishedV2Hashes() public view {
        (, bytes memory data) = SafeTxFile.read(UPGRADE_V2_SAFE_TX_PATH, OWNER_SAFE);
        assertEq(
            SafeTxHash.domainHash(1, OWNER_SAFE), 0x207fda37a9586cd3a9aab5723772693b57cb02a1e3c14b545a6f57a6437fcf5c
        );
        assertEq(
            SafeTxHash.messageHash(TOKEN, data, 22), 0x0f28516404ff06a42cdff6411719c58aab81c07edd258a399e612aec6857bce0
        );
        assertEq(
            SafeTxHash.safeTxHash(1, OWNER_SAFE, TOKEN, data, 22),
            0x7892a5efe874b91f3817833f730648e058c9f5893a83a134a24772e83f045690
        );
        assertEq(
            SafeTxHash.safeTxHash(1, OWNER_SAFE, TOKEN, data, 23),
            0xa64a84d0a18d19d5f39c4774dd3091a518cb94ad014f929f15cbf8b98b26be83
        );
    }
}
