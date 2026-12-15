// SPDX-License-Identifier: UNLICENSED
pragma solidity ^0.8.26;

import {UUPSUpgradeable} from "@openzeppelin/contracts-upgradeable/proxy/utils/UUPSUpgradeable.sol";
import {Test} from "forge-std/Test.sol";
import {CalderaTokenV2} from "../src/CalderaTokenV2.sol";
import {
    CALDERA_TOKEN_V2_SALT,
    OWNER_SAFE,
    ROLLBACK_SAFE_TX_PATH,
    TOKEN,
    UPGRADE_SAFE_TX_PATH,
    V1_IMPLEMENTATION
} from "../script/UpgradeToV2.s.sol";

/// @notice Checks that the Safe transaction files match the current build. If this fails after a code
///         change, regenerate them with `script/UpgradeToV2.s.sol` (see `upgrade/README.md`).
contract UpgradeToV2SafeFilesTest is Test {
    function testUpgradeFileTargetsCurrentBuild() public view {
        address implementation =
            vm.computeCreate2Address(CALDERA_TOKEN_V2_SALT, keccak256(type(CalderaTokenV2).creationCode));
        _checkSafeFile(UPGRADE_SAFE_TX_PATH, implementation);
    }

    function testRollbackFileTargetsV1() public view {
        _checkSafeFile(ROLLBACK_SAFE_TX_PATH, V1_IMPLEMENTATION);
    }

    function _checkSafeFile(string memory path, address implementation) internal view {
        string memory json = vm.readFile(path);
        assertEq(vm.parseJsonString(json, ".chainId"), "1");
        assertEq(vm.parseJsonAddress(json, ".meta.createdFromSafeAddress"), OWNER_SAFE);
        assertEq(vm.parseJsonAddress(json, ".transactions[0].to"), TOKEN);
        assertEq(vm.parseJsonString(json, ".transactions[0].value"), "0");
        assertEq(
            vm.parseJsonBytes(json, ".transactions[0].data"),
            abi.encodeCall(UUPSUpgradeable.upgradeToAndCall, (implementation, ""))
        );
        // Exactly one transaction in the batch
        assertFalse(vm.keyExistsJson(json, ".transactions[1]"));
    }
}
