// SPDX-License-Identifier: UNLICENSED
pragma solidity ^0.8.26;

import {Vm} from "forge-std/Vm.sol";

/// @notice Safe v1.3.0 transaction hashes, computed locally so signers' hashes don't depend on RPC output.
///         Covers what Safe Transaction Builder proposes for a single-call batch: a CALL with value 0 and
///         zero gas-refund parameters.
library SafeTxHash {
    bytes32 internal constant DOMAIN_SEPARATOR_TYPEHASH =
        0x47e79534a245952e8b16893a336b85a3d9ea9fa8c573f3d803afb92a79469218;
    bytes32 internal constant SAFE_TX_TYPEHASH = 0xbb8310d486368db6bd6f849402fdd73ad53d316b5a4b2644ad6efe0f941286d8;

    function domainHash(uint256 chainId, address safe) internal pure returns (bytes32) {
        return keccak256(abi.encode(DOMAIN_SEPARATOR_TYPEHASH, chainId, safe));
    }

    function messageHash(address to, bytes memory data, uint256 nonce) internal pure returns (bytes32) {
        return keccak256(
            abi.encode(
                SAFE_TX_TYPEHASH, to, uint256(0), keccak256(data), uint8(0), 0, 0, 0, address(0), address(0), nonce
            )
        );
    }

    function safeTxHash(uint256 chainId, address safe, address to, bytes memory data, uint256 nonce)
        internal
        pure
        returns (bytes32)
    {
        return keccak256(
            abi.encodePacked(bytes1(0x19), bytes1(0x01), domainHash(chainId, safe), messageHash(to, data, nonce))
        );
    }
}

/// @notice Reads and writes Safe Transaction Builder batch files that hold exactly one call, which Safe
///         proposes as a direct CALL (not a MultiSend), so the hashes in `SafeTxHash` apply.
library SafeTxFile {
    Vm private constant vm = Vm(address(uint160(uint256(keccak256("hevm cheat code")))));

    function write(
        string memory path,
        address safe,
        address to,
        bytes memory data,
        string memory name,
        string memory description
    ) internal {
        // JSON needs double quotes inside the Solidity literals.
        // solhint-disable quotes
        vm.writeFile(
            path,
            string.concat(
                '{"version":"1.0","chainId":"1","createdAt":',
                vm.toString(block.timestamp * 1000),
                ',"meta":{"name":"',
                name,
                '","description":"',
                description,
                '","txBuilderVersion":"1.16.5","createdFromSafeAddress":"',
                vm.toString(safe),
                '","createdFromOwnerAddress":""},"transactions":[{"to":"',
                vm.toString(to),
                '","value":"0","data":"',
                vm.toString(data),
                '","contractMethod":null,"contractInputsValues":null}]}\n'
            )
        );
        // solhint-enable quotes
    }

    /// @dev Returns the single call in the file, reverting unless the file has the shape `write` produces.
    function read(string memory path, address safe) internal view returns (address to, bytes memory data) {
        string memory json = vm.readFile(path);
        require(keccak256(bytes(vm.parseJsonString(json, ".chainId"))) == keccak256("1"), "chainId is not 1");
        require(vm.parseJsonAddress(json, ".meta.createdFromSafeAddress") == safe, "file is for another Safe");
        require(keccak256(bytes(vm.parseJsonString(json, ".transactions[0].value"))) == keccak256("0"), "value != 0");
        require(!vm.keyExistsJson(json, ".transactions[1]"), "more than one transaction");
        to = vm.parseJsonAddress(json, ".transactions[0].to");
        data = vm.parseJsonBytes(json, ".transactions[0].data");
    }
}
