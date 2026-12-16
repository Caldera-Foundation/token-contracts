# CalderaTokenV3: Audit Prep

**Change under review:** an upgrade to the ERA token that lets the owner move the whole balance out of a frozen account. It's one new 33-line contract that inherits the deployed `CalderaTokenV2` unchanged.

**Baseline:** V2, live since block 26302097 (Safe nonce 22, tx `0x8bca826e1e0105893afd7baeb281cf8978ce6d4d7877fec47693b532122091c9`). V2's deployment, addresses and admin model are described in [`upgrade/README.md`](upgrade/README.md).

## 1. Scope

| File | Status | SHA-256 |
|---|---|---|
| [`src/CalderaTokenV3.sol`](src/CalderaTokenV3.sol) | **In scope**: the upgrade | `75118a748ff443975785e88675a955c69d7d9925f05098d8848a1a7645e733ba` |
| [`script/UpgradeToV3.s.sol`](script/UpgradeToV3.s.sol) | **In scope** (light review): CREATE2 deployment, Safe Transaction Builder files, local simulation | `17fcf825f51843c8e1d3409f03787b89e7a232bb41b65ba9c9280d6c21642aa7` |
| [`script/SafeTxBuilder.sol`](script/SafeTxBuilder.sol) | **In scope** (light review): Safe v1.3.0 hash computation and the Safe file format | `fab8020bdf70f1cf011c438e44718d3ceed2f76efa33fd9ad21ef8826e60a7c8` |
| `src/CalderaToken.sol`, `src/CalderaTokenV2.sol` | Baseline, deployed and unchanged | see [`upgrade/README.md`](upgrade/README.md) |

The dependencies, toolchain and compiler settings are the same as for V2.

## 2. What changed

```solidity
contract CalderaTokenV3 is CalderaTokenV2 {
    event FrozenBalanceTransferred(address indexed from, address indexed to, uint256 amount);
    error AccountNotFrozen(address account);
    error InvalidRecipient(address to);

    function transferFrozenBalance(address account, address to) external onlyOwner;
}
```

| Interface item | Selector / topic |
|---|---|
| `transferFrozenBalance(address,address)` | `0x658cbfbb` |
| `AccountNotFrozen(address)` | `0xfc782479` |
| `InvalidRecipient(address)` | `0x17858bbe` |
| `FrozenBalanceTransferred(address,address,uint256)` | `0xc7396631…61da` |

### Behavior

| Case | Result |
|---|---|
| Caller isn't the owner | Reverts with `OwnableUnauthorizedAccount` |
| `account` isn't frozen, or is `address(0)` | Reverts with `AccountNotFrozen(account)` |
| `to` is `address(0)` (a burn) or `account` | Reverts with `InvalidRecipient(to)` |
| `to` is frozen | Allowed: frozen accounts can receive |
| `account` has a zero balance | Succeeds and moves 0. Both events are emitted. |
| Otherwise | Moves `balanceOf(account)` to `to` and emits `Transfer` and `FrozenBalanceTransferred`. `account` stays frozen. No allowance is used. |

**Mechanism.** The function calls `CalderaToken._update(account, to, amount)` with an explicit base. Under V3's C3 linearization, that skips only `CalderaTokenV2._update`, which is the freeze check, and runs `ERC20VotesUpgradeable._update`, then `ERC20Upgradeable._update`. So balances, total supply and vote checkpoints update exactly as in a normal transfer. It's the only call site in `src/` that skips the freeze check, and it's reachable only through this owner-gated function.

**Storage.** There's no new state. Slots 0-2 (`mintCapBips`, `nextMint`, `isFrozen`) are unchanged and OpenZeppelin state is ERC-7201 namespaced. A fork test checks that the upgrade writes only the ERC-1967 implementation slot. Runtime size grows from 16,374 to 16,863 bytes.

**Upgrade.** `upgradeToAndCall(V3, 0x)` with no initializer. The on-chain initializer version stays at 2. The procedure and rollback are in [`upgrade/UPGRADE-TO-V3.md`](upgrade/UPGRADE-TO-V3.md).

## 3. Design decisions and points for review

1. **Owner seizure is policy.** Together with V2's `freeze`, the owner, a 3-of-4 Safe, can move any holder's balance in two transactions with no delay. That was already possible in V1 through an upgrade. V3 makes it a first-class function, which can be monitored through its own event, instead of requiring arbitrary code. Open question 1 is about adding a delay.
2. **Whole balance only.** There's no partial amount. That keeps the call idempotent, so a replay moves 0. A partial seizure would be `unfreeze`, then a `transfer` by the holder, which isn't possible for a hostile holder.
3. **`address(0)` is never a source.** Moving "from" `address(0)` would go down `ERC20._update`'s mint branch, with value 0 because `balanceOf(0)` is 0. V2's `freeze(address(0))` is accepted, so V3 rejects it explicitly. V2's `freeze` isn't `virtual`, so V3 can't stop `address(0)` from being frozen, which blocks mints. That's documented as an operational rule.
4. **The account stays frozen.** Any tokens it receives later are blocked too, and they can be moved with another call.
5. **Votes move with the balance.** The source's delegatee loses the voting units and the recipient's delegatee gains them. Past checkpoints are unchanged.

## 4. Release tooling (lessons from the 2026-11-17 security audit of the rollout scripts)

The audit was done in a separate working copy, against an earlier, ad-hoc rollout script. Its confirmed finding was that the script took the new implementation address as input, and checked only that it was UUPS-shaped and behaved correctly in simulation. So signers could have been handed hashes for a lookalike contract. The tooling here avoids that by design:

- **The implementation address is never input.** It's `CREATE2(keccak256("CalderaTokenV3"), keccak256(creationCode))` through the deterministic deployer, so it commits to the exact bytecode. `testImplementationCodeIsThisBuild` re-derives the runtime code on a fork and compares it byte for byte.
- **Signer hashes are computed locally** from the Safe v1.3.0 EIP-712 typehashes. They're checked against the hashes published and signed for V2 (`testLocalSafeHashesMatchPublishedV2Hashes`) and against the live Safe's `getTransactionHash` (`testLocalSafeHashMatchesSafe`).
- **The script runs only on mainnet,** and only when the proxy is on V2 or on this V3 build, the owner is the Safe, and no ownership transfer is pending.
- **The script simulates before writing,** executing every pending Safe call as the Safe on its local fork. The fork tests replay the exact files that will be signed.

## 5. Tests

| Suite | Tests | What it covers |
|---|---|---|
| `test/CalderaTokenV3.t.sol` | 58 | All 22 baseline and 16 V2 tests rerun on a proxy upgraded placeholder → V1 → V2 → V3, plus 20 V3 tests. They cover every row of the §2 behavior table: events, votes, allowance-free, frozen recipient, empty account, unfreeze afterwards, fuzzed amounts and recipients, fuzzed non-owner callers, after renounce, a freeze set under V2 surviving the upgrade, rollback to V2, `isFrozen` still at slot 2, and the implementation can't be initialized. |
| `test/UpgradeToV3.t.sol` | 7 | The Safe files match the current build; the transfer file is well formed when present; the CREATE2 helper matches forge's; calldata encode/decode round-trips; the local Safe hashes reproduce the published V2 hashes. |
| `test/CalderaTokenV3.mainnet.t.sol` | 7 | Fork at the latest block, replaying the exact Safe files as the owner Safe. Checks that the baseline is V2, the code at the V3 address is this build, the local hash equals the Safe's, only the implementation slot changes, state is preserved for live holders including the frozen account, the transfer moves the full live frozen balance (38,603,848.94 ERA) with supply unchanged, and rollback to V2 keeps balances and freezes. |
| Existing suites | | Unchanged. The V2 fork suite now forks block 26302096, the last V1 block, so it needs an archive RPC. |

```shell
forge test                               # 172 passing, 17 fork tests skipped
MAINNET_RPC_URL=<archive rpc> forge test # 189 passing
```

## 6. Open questions

1. **Should `transferFrozenBalance` require a delay**, such as a minimum time since `freeze` or a timelock? Today a freeze and a seizure can run back to back.
2. **Should `freeze(address(0))` be prevented?** It can't be fixed in V3 without changing V2's `freeze`, which isn't `virtual`. The options are a V3 override of `_update` that ignores `isFrozen[address(0)]` for mints, or an operational rule (the current choice).
3. **Should the source account be unfrozen automatically** after a full seizure? Today it stays frozen on purpose.
