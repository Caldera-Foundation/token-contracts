// SPDX-License-Identifier: UNLICENSED
pragma solidity ^0.8.26;

// Operator script: its console output (addresses, hashes for signers) is the point.
// solhint-disable no-console

import {ERC1967Utils} from "@openzeppelin/contracts/proxy/ERC1967/ERC1967Utils.sol";
import {UUPSUpgradeable} from "@openzeppelin/contracts-upgradeable/proxy/utils/UUPSUpgradeable.sol";
import {Script, console} from "forge-std/Script.sol";
import {CalderaTokenV3} from "../src/CalderaTokenV3.sol";
import {SafeTxFile, SafeTxHash} from "./SafeTxBuilder.sol";
import {OWNER_SAFE, TOKEN} from "./UpgradeToV2.s.sol";

/// @dev Live since block 26302097 (Safe nonce 22). Deployed by `script/UpgradeToV2.s.sol`.
address constant V2_IMPLEMENTATION = 0xFbd4ee3E73744904C5a228262C74d3ed2C5Ec733;

// Same scheme as V2: CREATE2 through the standard deterministic deployer, so the address depends only on
// this salt and the exact compiled bytecode. The upgrade file can therefore only point at this build; any
// other code, including a lookalike, has a different address. Never take the implementation address as input.
bytes32 constant CALDERA_TOKEN_V3_SALT = keccak256("CalderaTokenV3");

/// @dev Frozen on mainnet; the first `transferFrozenBalance` moves its balance. Override with `FROZEN_ACCOUNT`.
address constant DEFAULT_FROZEN_ACCOUNT = 0x5227f603C1eE34CE3C06eFe6477003BDfCCB2f8c;

string constant UPGRADE_V3_SAFE_TX_PATH = "upgrade/upgrade-to-v3.safe.json";
string constant ROLLBACK_V2_SAFE_TX_PATH = "upgrade/rollback-to-v2.safe.json";
string constant TRANSFER_FROZEN_SAFE_TX_PATH = "upgrade/transfer-frozen-balance.safe.json";

function v3Implementation() pure returns (address) {
    return computeCreate2(CALDERA_TOKEN_V3_SALT, keccak256(type(CalderaTokenV3).creationCode));
}

/// @dev CREATE2 address through the deterministic deployer `0x4e59b44847b379578588920cA78FbF26c0B4956C`.
function computeCreate2(bytes32 salt, bytes32 initCodeHash) pure returns (address) {
    return address(
        uint160(
            uint256(
                keccak256(
                    abi.encodePacked(bytes1(0xff), 0x4e59b44847b379578588920cA78FbF26c0B4956C, salt, initCodeHash)
                )
            )
        )
    );
}

function upgradeCalldata(address implementation) pure returns (bytes memory) {
    return abi.encodeCall(UUPSUpgradeable.upgradeToAndCall, (implementation, ""));
}

function transferFrozenCalldata(address account, address to) pure returns (bytes memory) {
    return abi.encodeCall(CalderaTokenV3.transferFrozenBalance, (account, to));
}

/// @dev Inverse of `transferFrozenCalldata`; reverts on any other input, including non-canonical encodings.
function decodeTransferFrozenCalldata(bytes memory data) pure returns (address account, address to) {
    require(
        data.length == 68 && bytes4(data) == CalderaTokenV3.transferFrozenBalance.selector,
        "not a transferFrozenBalance call"
    );
    assembly {
        account := mload(add(data, 36))
        to := mload(add(data, 68))
    }
    require(keccak256(transferFrozenCalldata(account, to)) == keccak256(data), "non-canonical calldata");
}

/// @notice Deploys the `CalderaTokenV3` implementation (skipped if it's already deployed) and writes Safe
///         Transaction Builder files for the upgrade, the rollback to V2 and, when `RECIPIENT` is set, the
///         `transferFrozenBalance` call. Before writing anything it executes the pending Safe calls on the
///         local fork as the owner Safe and checks the outcome. Run without `--broadcast` to only compute
///         the address and write the files.
///
///         Works before the upgrade (proxy on V2: simulates the upgrade, then the transfer at the next nonce)
///         and after it (proxy on V3: the transfer is the next transaction), so the transfer file can be
///         generated once the recipient is decided.
/// @dev Env: `RECIPIENT` (optional), `FROZEN_ACCOUNT` (default `DEFAULT_FROZEN_ACCOUNT`), `SAFE_NONCE`
///      (default: the Safe's current nonce; set it if other transactions are queued ahead).
contract UpgradeToV3Script is Script {
    function run() public returns (address implementation) {
        // The files and hashes are for chain id 1 only.
        require(block.chainid == 1, "UpgradeToV3Script: Ethereum mainnet only");
        CalderaTokenV3 token = CalderaTokenV3(TOKEN);
        require(token.owner() == OWNER_SAFE, "token owner is not the expected Safe");
        require(token.pendingOwner() == address(0), "an ownership transfer is pending");

        implementation = v3Implementation();
        address current = _implementation();
        bool upgraded = current == implementation;
        require(upgraded || current == V2_IMPLEMENTATION, "proxy is on neither V2 nor this V3 build");

        if (implementation.code.length == 0) {
            vm.broadcast();
            CalderaTokenV3 deployed = new CalderaTokenV3{salt: CALDERA_TOKEN_V3_SALT}();
            require(address(deployed) == implementation, "unexpected implementation address");
        }

        uint256 nonce = vm.envOr("SAFE_NONCE", _safeNonce());
        console.log("CalderaTokenV3 implementation:", implementation);
        console.log("Runtime codehash (compare on Etherscan):");
        console.logBytes32(implementation.codehash);

        bytes memory upgradeData = upgradeCalldata(implementation);
        if (upgraded) {
            console.log("Proxy already upgraded to V3; no upgrade transaction needed.");
        } else {
            _simulateUpgrade(implementation);
            _printHashes("upgrade-to-v3", upgradeData, nonce++);
        }
        SafeTxFile.write(
            UPGRADE_V3_SAFE_TX_PATH,
            OWNER_SAFE,
            TOKEN,
            upgradeData,
            "Upgrade ERA token to CalderaTokenV3",
            "Points the ERA proxy at the CalderaTokenV3 implementation (adds transferFrozenBalance). No initializer call."
        );
        SafeTxFile.write(
            ROLLBACK_V2_SAFE_TX_PATH,
            OWNER_SAFE,
            TOKEN,
            upgradeCalldata(V2_IMPLEMENTATION),
            "Roll back ERA token to CalderaTokenV2",
            "Points the ERA proxy back at the CalderaTokenV2 implementation."
        );

        address recipient = vm.envOr("RECIPIENT", address(0));
        if (recipient == address(0)) {
            console.log("RECIPIENT not set: no transferFrozenBalance file written.");
        } else {
            address frozen = vm.envOr("FROZEN_ACCOUNT", DEFAULT_FROZEN_ACCOUNT);
            bytes memory transferData = transferFrozenCalldata(frozen, recipient);
            _simulateTransfer(frozen, recipient, transferData);
            SafeTxFile.write(
                TRANSFER_FROZEN_SAFE_TX_PATH,
                OWNER_SAFE,
                TOKEN,
                transferData,
                "Move a frozen ERA balance",
                "Calls transferFrozenBalance(account, to) on the ERA token. Requires CalderaTokenV3."
            );
            _printHashes("transfer-frozen-balance", transferData, nonce);
        }
        _printHashes("rollback-to-v2 (only if needed)", upgradeCalldata(V2_IMPLEMENTATION), nonce);
    }

    /// @dev Local fork only, never broadcast.
    function _simulateUpgrade(address implementation) internal {
        CalderaTokenV3 token = CalderaTokenV3(TOKEN);
        uint256 supply = token.totalSupply();
        vm.prank(OWNER_SAFE);
        (bool ok,) = TOKEN.call(upgradeCalldata(implementation));
        require(ok, "simulated upgrade failed");
        require(_implementation() == implementation, "simulated upgrade did not change the implementation");
        require(token.owner() == OWNER_SAFE && token.pendingOwner() == address(0), "ownership changed");
        require(token.totalSupply() == supply, "supply changed");
    }

    /// @dev Local fork only, never broadcast. Runs after `_simulateUpgrade` or on an already upgraded proxy.
    function _simulateTransfer(address frozen, address recipient, bytes memory transferData) internal {
        CalderaTokenV3 token = CalderaTokenV3(TOKEN);
        require(token.isFrozen(frozen), "FROZEN_ACCOUNT is not frozen");
        uint256 supply = token.totalSupply();
        uint256 amount = token.balanceOf(frozen);
        uint256 recipientBefore = token.balanceOf(recipient);
        vm.prank(OWNER_SAFE);
        (bool ok,) = TOKEN.call(transferData);
        require(ok, "simulated transferFrozenBalance failed");
        require(token.balanceOf(frozen) == 0, "frozen balance not moved");
        require(token.balanceOf(recipient) == recipientBefore + amount, "recipient not credited");
        require(token.totalSupply() == supply, "supply changed");
        console.log("Frozen account:", frozen);
        console.log("Recipient:     ", recipient);
        console.log("Amount (wei):  ", amount);
        if (amount == 0) console.log("WARNING: the frozen account has no balance; the transfer would move nothing.");
    }

    function _printHashes(string memory label, bytes memory data, uint256 nonce) internal pure {
        console.log("");
        console.log(string.concat("Safe tx: ", label, ", nonce"), nonce);
        console.log("  domain hash:");
        console.logBytes32(SafeTxHash.domainHash(1, OWNER_SAFE));
        console.log("  message hash:");
        console.logBytes32(SafeTxHash.messageHash(TOKEN, data, nonce));
        console.log("  safe tx hash:");
        console.logBytes32(SafeTxHash.safeTxHash(1, OWNER_SAFE, TOKEN, data, nonce));
    }

    function _safeNonce() internal view returns (uint256) {
        (bool ok, bytes memory ret) = OWNER_SAFE.staticcall(abi.encodeWithSignature("nonce()"));
        require(ok && ret.length == 32, "could not read the Safe nonce");
        return abi.decode(ret, (uint256));
    }

    function _implementation() internal view returns (address) {
        return address(uint160(uint256(vm.load(TOKEN, ERC1967Utils.IMPLEMENTATION_SLOT))));
    }
}
