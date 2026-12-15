// SPDX-License-Identifier: UNLICENSED
pragma solidity ^0.8.26;

import {ERC1967Proxy} from "@openzeppelin/contracts/proxy/ERC1967/ERC1967Proxy.sol";
import {Test} from "forge-std/Test.sol";
import {CalderaToken} from "../src/CalderaToken.sol";
import {V2_IMPLEMENTATION} from "../script/UpgradeToV3.s.sol";

/// @notice Checks that this repo, built with the settings in `foundry.toml`, produces exactly the
///         code running on mainnet for the ERA token proxy and implementation (including the
///         metadata hash, which covers the source files, compiler settings, and remappings).
///         Skipped unless `MAINNET_RPC_URL` is set.
contract CalderaTokenMainnetTest is Test {
    address internal constant PROXY = 0xE2AD0BF751834f2fbdC62A41014f84d67cA1de2A;
    address internal constant IMPLEMENTATION = 0x1a91cAf199a6B309d9C74a9b43AeD8C6674D6e43;
    // What the proxy points at today. V2 since block 26302097 (Safe nonce 22, tx 0x8bca826e…);
    // update this after each upgrade.
    address internal constant LIVE_IMPLEMENTATION = V2_IMPLEMENTATION;

    // ERC-1967 implementation slot: bytes32(uint256(keccak256("eip1967.proxy.implementation")) - 1)
    bytes32 internal constant IMPLEMENTATION_SLOT = 0x360894a13ba1a3210667c828492db98dca3e2076cc3735a920a3ca505d382bbc;

    modifier onMainnetFork() {
        string memory rpcUrl = vm.envOr("MAINNET_RPC_URL", string(""));
        if (bytes(rpcUrl).length == 0) {
            vm.skip(true);
        } else {
            vm.createSelectFork(rpcUrl);
            _;
        }
    }

    function testProxyPointsAtImplementation() public onMainnetFork {
        address current = address(uint160(uint256(vm.load(PROXY, IMPLEMENTATION_SLOT))));
        assertEq(current, LIVE_IMPLEMENTATION, "proxy implementation changed; update the baseline");
    }

    function testImplementationBytecodeMatchesMainnet() public onMainnetFork {
        bytes memory onchain = IMPLEMENTATION.code;
        assertGt(onchain.length, 0);

        // Re-deploy at the same address so the UUPS `__self` immutable (the implementation's own
        // address) is the same as on mainnet. Everything else must match byte-for-byte. This uses the
        // creation code from this compilation, not the artifact in `out/`, so artifacts from other
        // builds (e.g. `forge coverage`, which disables the optimizer) can't interfere.
        vm.etch(IMPLEMENTATION, type(CalderaToken).creationCode);
        (bool success, bytes memory runtimeCode) = IMPLEMENTATION.call("");
        require(success, "constructor failed");
        vm.etch(IMPLEMENTATION, runtimeCode);

        assertEq(IMPLEMENTATION.code.length, onchain.length, "bytecode length differs");
        assertEq(keccak256(IMPLEMENTATION.code), keccak256(onchain), "bytecode differs");
    }

    function testProxyBytecodeMatchesMainnet() public onMainnetFork {
        assertEq(keccak256(PROXY.code), keccak256(type(ERC1967Proxy).runtimeCode), "proxy bytecode differs");
    }

    function testOnchainInitializerVersion() public onMainnetFork {
        // OpenZeppelin v5 Initializable storage slot (ERC-7201 namespace "openzeppelin.storage.Initializable").
        // The next upgrade's initializer, if any, must use `reinitializer(3)` or higher.
        bytes32 slot = 0xf0c57e16840df040f15088dc2f81fe391c3923bec73e23a9662efc9c229c6a00;
        assertEq(uint64(uint256(vm.load(PROXY, slot))), 2);
        assertEq(CalderaToken(PROXY).symbol(), "ERA");
    }
}
