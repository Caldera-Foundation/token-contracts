// SPDX-License-Identifier: UNLICENSED
pragma solidity ^0.8.26;

import {UUPSUpgradeable} from "@openzeppelin/contracts-upgradeable/proxy/utils/UUPSUpgradeable.sol";
import {Script, console} from "forge-std/Script.sol";
import {CalderaTokenV2} from "../src/CalderaTokenV2.sol";

address constant TOKEN = 0xE2AD0BF751834f2fbdC62A41014f84d67cA1de2A;
address constant OWNER_SAFE = 0xf001A29287d960e4cBDdb5ebbe8289a1a5CDBf3A;
address constant V1_IMPLEMENTATION = 0x1a91cAf199a6B309d9C74a9b43AeD8C6674D6e43;

// The implementation is deployed with CREATE2 through the standard deterministic deployer, so its
// address depends only on this salt and the exact compiled bytecode. That lets the Safe transaction be
// prepared and checked before deployment, and any change to the code produces a different address.
bytes32 constant CALDERA_TOKEN_V2_SALT = keccak256("CalderaTokenV2");

string constant UPGRADE_SAFE_TX_PATH = "upgrade/upgrade-to-v2.safe.json";
string constant ROLLBACK_SAFE_TX_PATH = "upgrade/rollback-to-v1.safe.json";

/// @notice Deploys the `CalderaTokenV2` implementation (skipped if it's already deployed) and writes
///         Safe Transaction Builder files for the upgrade and for rolling back to V1.
///         Run without `--broadcast` to only compute the address and write the files.
contract UpgradeToV2Script is Script {
    function run() public returns (address implementation) {
        implementation = vm.computeCreate2Address(CALDERA_TOKEN_V2_SALT, keccak256(type(CalderaTokenV2).creationCode));

        if (implementation.code.length == 0) {
            vm.broadcast();
            CalderaTokenV2 deployed = new CalderaTokenV2{salt: CALDERA_TOKEN_V2_SALT}();
            require(address(deployed) == implementation, "unexpected implementation address");
        } else {
            console.log("Implementation already deployed");
        }

        vm.writeFile(
            UPGRADE_SAFE_TX_PATH,
            _safeTxBuilderJson(
                "Upgrade ERA token to CalderaTokenV2",
                "Points the ERA proxy at the CalderaTokenV2 implementation (adds freeze/unfreeze). No initializer call.",
                implementation
            )
        );
        vm.writeFile(
            ROLLBACK_SAFE_TX_PATH,
            _safeTxBuilderJson(
                "Roll back ERA token to CalderaToken (V1)",
                "Points the ERA proxy back at the original CalderaToken implementation.",
                V1_IMPLEMENTATION
            )
        );

        console.log("CalderaTokenV2 implementation:", implementation);
        console.log("Safe transaction files:", UPGRADE_SAFE_TX_PATH, ROLLBACK_SAFE_TX_PATH);
        console.log("Upgrade calldata (to the token proxy, value 0):");
        console.logBytes(upgradeCalldata(implementation));
    }

    function upgradeCalldata(address implementation) public pure returns (bytes memory) {
        return abi.encodeCall(UUPSUpgradeable.upgradeToAndCall, (implementation, ""));
    }

    /// @dev Safe Transaction Builder batch file with a single call to the token proxy.
    function _safeTxBuilderJson(string memory name, string memory description, address implementation)
        internal
        view
        returns (string memory)
    {
        return string.concat(
            '{"version":"1.0","chainId":"1","createdAt":',
            vm.toString(block.timestamp * 1000),
            ',"meta":{"name":"',
            name,
            '","description":"',
            description,
            '","txBuilderVersion":"1.16.5","createdFromSafeAddress":"',
            vm.toString(OWNER_SAFE),
            '","createdFromOwnerAddress":""},"transactions":[{"to":"',
            vm.toString(TOKEN),
            '","value":"0","data":"',
            vm.toString(upgradeCalldata(implementation)),
            '","contractMethod":null,"contractInputsValues":null}]}\n'
        );
    }
}
