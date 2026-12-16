// SPDX-License-Identifier: MIT
pragma solidity =0.8.26;

import {CalderaToken} from "./CalderaToken.sol";
import {CalderaTokenV2} from "./CalderaTokenV2.sol";

/// @title Caldera Token Contract, V3
/// @notice Lets the owner move a frozen account's whole balance to another address.
/// @dev Upgrade with `upgradeToAndCall(newImplementation, "")`; no initializer is needed.
///      Adds no state variables, so the storage layout is the same as `CalderaTokenV2`'s.
contract CalderaTokenV3 is CalderaTokenV2 {
    event FrozenBalanceTransferred(address indexed from, address indexed to, uint256 amount);

    error AccountNotFrozen(address account);
    error InvalidRecipient(address to);

    /// @notice Moves the entire balance of frozen `account` to `to`. `account` stays frozen.
    /// @dev Calls `CalderaToken._update` directly to skip `CalderaTokenV2`'s freeze check, so
    ///      balances, total supply, and vote checkpoints update as in a normal transfer.
    ///      `address(0)` is never a valid source, even if it was frozen, since moving "from" it
    ///      would be a mint.
    function transferFrozenBalance(address account, address to) external onlyOwner {
        if (account == address(0) || !isFrozen[account]) {
            revert AccountNotFrozen(account);
        }
        if (to == address(0) || to == account) {
            revert InvalidRecipient(to);
        }
        uint256 amount = balanceOf(account);
        CalderaToken._update(account, to, amount);
        emit FrozenBalanceTransferred(account, to, amount);
    }
}
