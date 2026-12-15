// SPDX-License-Identifier: MIT
pragma solidity =0.8.26;

import {CalderaToken} from "./CalderaToken.sol";

/// @title Caldera Token Contract, V2
/// @notice Adds owner-controlled freezing of individual accounts to `CalderaToken`. Tokens can't
///         leave a frozen account (via `transfer` or `transferFrom`). A frozen account can still
///         receive tokens, approve, and delegate.
/// @dev Upgrade with `upgradeToAndCall(newImplementation, "")`; no initializer is needed.
///      `isFrozen` takes storage slot 2, after `CalderaToken`'s state, so later versions should
///      inherit from this contract.
contract CalderaTokenV2 is CalderaToken {
    mapping(address account => bool) public isFrozen;

    event Frozen(address indexed account);
    event Unfrozen(address indexed account);

    error AccountFrozen(address account);

    /// @notice Freezes `account`'s tokens.
    function freeze(address account) external onlyOwner {
        isFrozen[account] = true;
        emit Frozen(account);
    }

    /// @notice Unfreezes `account`'s tokens.
    function unfreeze(address account) external onlyOwner {
        isFrozen[account] = false;
        emit Unfrozen(account);
    }

    function _update(address from, address to, uint256 value) internal virtual override {
        if (isFrozen[from]) {
            revert AccountFrozen(from);
        }
        super._update(from, to, value);
    }
}
