# Runbook: upgrade ERA to `CalderaTokenV3` and move a frozen balance

**Status:** proposed, not reviewed. Don't execute until [`src/CalderaTokenV3.sol`](../src/CalderaTokenV3.sol) is signed off. Its SHA-256 is `75118a748ff443975785e88675a955c69d7d9925f05098d8848a1a7645e733ba`.

| | Address |
|---|---|
| ERA token (proxy) | `0xE2AD0BF751834f2fbdC62A41014f84d67cA1de2A` |
| Owner Safe (3-of-4) | `0xf001A29287d960e4cBDdb5ebbe8289a1a5CDBf3A` |
| Current implementation (V2, live since block 26302097, Safe nonce 22) | `0xFbd4ee3E73744904C5a228262C74d3ed2C5Ec733` |
| New implementation (V3), not yet deployed | `0x84f8973C3Ef167BD096B6F85d0CA88633195Aee7` |
| Frozen account to drain (frozen on mainnet, 38,603,848.935213817280136568 ERA at block 26436549) | `0x5227f603C1eE34CE3C06eFe6477003BDfCCB2f8c` |

## What V3 changes

V3 inherits V2 unchanged and adds one owner-only function:

```solidity
function transferFrozenBalance(address account, address to) external onlyOwner;
```

- **What it moves:** the whole balance of a frozen `account` to `to`, through `CalderaToken._update`. That skips only V2's freeze check, so balances, total supply and vote checkpoints update exactly as in a normal transfer.
- **What it requires:**
  - `account` is frozen and isn't `address(0)`. Otherwise it reverts with `AccountNotFrozen`.
  - `to` is neither `address(0)`, which would burn the tokens, nor `account`. Otherwise it reverts with `InvalidRecipient`.
  - No allowance.
- **After the call:** `account` stays frozen. `to` may itself be frozen, since frozen accounts can receive.
- **Events:** `Transfer(account, to, amount)` and `FrozenBalanceTransferred(account, to, amount)`.
- **Storage and initializer:** V3 adds no state, so `isFrozen` stays in slot 2. It needs no initializer, and the on-chain initializer version stays at 2.

Review notes are in [`AUDIT_PREP_V3.md`](../AUDIT_PREP_V3.md).

| File | Use |
|---|---|
| [`upgrade-to-v3.safe.json`](upgrade-to-v3.safe.json) | The upgrade (`upgradeToAndCall(V3, 0x)`) |
| `transfer-frozen-balance.safe.json` | The `transferFrozenBalance(0x5227…2f8c, RECIPIENT)` call. Written only when the script runs with `RECIPIENT` set. |
| [`rollback-to-v2.safe.json`](rollback-to-v2.safe.json) | The rollback, if needed |

## 1. Pre-flight

- **Choose the recipient** of the frozen balance, then generate its Safe file without broadcasting. The command also refreshes the other two files; only `createdAt` changes if the code hasn't:

  ```shell
  RECIPIENT=0x… forge script script/UpgradeToV3.s.sol:UpgradeToV3Script --rpc-url <mainnet-rpc>
  ```

  The script refuses to run on any chain except Ethereum mainnet (chain id 1). It also refuses if the owner isn't the Safe, an ownership transfer is pending, or the proxy is on neither V2 nor this V3 build.

  It works before the upgrade (the transfer is then nonce N+1) and after it (the transfer is the next nonce). So if the recipient is decided after the upgrade has executed, rerun it then.

  Before writing any file, it executes the upgrade and the transfer on its local fork as the Safe. It checks:
  - that only the implementation changes and the owner, `pendingOwner` and supply are unchanged;
  - that the frozen balance moves in full to `RECIPIENT`.

  It prints the amount that would move.
- **Run the tests.** Run `forge test`, then `MAINNET_RPC_URL=<rpc> forge test`.
  - `test/UpgradeToV3.t.sol` fails if the Safe files don't match the current build or the frozen account.
  - `test/CalderaTokenV3.mainnet.t.sol` replays the exact Safe files as the owner Safe on a fork of the current block. It checks that only the implementation slot changes, that state and freezes are preserved, that the transfer moves the whole balance, that the rollback works, that the code at the V3 address is this build, and that the locally computed Safe hash equals the Safe's own.
  - `test/CalderaTokenV2.mainnet.t.sol` forks block 26302096, so it needs an archive RPC.
- **Check the Safe's queue.** The hashes below assume the upgrade is nonce 24 and the transfer is nonce 25. If anything else is queued first, rerun the script with `SAFE_NONCE=<n>`. It recomputes the hashes locally, using the Safe v1.3.0 EIP-712 typehashes rather than RPC output.

## 2. Deploy the implementation

Any wallet can deploy it. It doesn't need to be a Safe signer. Use a hardware wallet or an encrypted keystore, not `--private-key`:

```shell
forge script script/UpgradeToV3.s.sol:UpgradeToV3Script --rpc-url <mainnet-rpc> --broadcast --ledger   # or --account <keystore>
forge verify-contract 0x84f8973C3Ef167BD096B6F85d0CA88633195Aee7 src/CalderaTokenV3.sol:CalderaTokenV3 --chain mainnet --verifier sourcify
forge verify-contract 0x84f8973C3Ef167BD096B6F85d0CA88633195Aee7 src/CalderaTokenV3.sol:CalderaTokenV3 --chain mainnet --etherscan-api-key <key>
```

The address is the CREATE2 address of this exact bytecode through `0x4e59b44847b379578588920cA78FbF26c0B4956C`, with salt `keccak256("CalderaTokenV3")`.

- **The upgrade file can only target this build.** Any other code, including a lookalike with a hidden function, would have a different address. That is the fix for the "unbound implementation address" finding from the era-erc20 audit.
- **It's safe to rerun.** The script skips deployment if the code is already there.
- **Check the code.** The runtime codehash the script prints is `0x9386ec90921c7c99ae5007ae3c23e4df96f94420de3d178df75976abfc758c16`; compare it with Etherscan. `testImplementationCodeIsThisBuild` checks the deployed code byte for byte.

## 3. Propose the Safe transactions

Import each file in Safe{Wallet} under **Apps**, then **Transaction Builder**: first `upgrade-to-v3.safe.json` (nonce 24), then `transfer-frozen-balance.safe.json` (nonce 25).

- **Each file is one call,** so it's proposed as a direct CALL to the token. If the UI shows a MultiSend, the hashes won't match, so stop.
- **Order matters.** The transfer reverts until the upgrade has executed.
- **Batching is possible but changes the hashes.** You could combine both calls into one MultiSend, but then the hashes below don't apply and it needs its own review.

## 4. Signer checklist

- [ ] **To:** `0xE2AD0BF751834f2fbdC62A41014f84d67cA1de2A`. **Value:** 0. **Operation:** Call. `safeTxGas`, `baseGas`, `gasPrice` are 0, and `gasToken` and `refundReceiver` are `0x0`.
- [ ] **Upgrade:** `upgradeToAndCall(0x84f8973C3Ef167BD096B6F85d0CA88633195Aee7, 0x)`. The address is verified on Etherscan as `CalderaTokenV3`, with the runtime codehash above.
- [ ] **Transfer:** `transferFrozenBalance(0x5227f603C1eE34CE3C06eFe6477003BDfCCB2f8c, <agreed recipient>)`. Check the recipient against the agreed address out of band, not against the file alone.
- [ ] Your device shows these hashes:

| Transaction | Nonce | Message hash | Safe tx hash |
|---|---|---|---|
| upgrade-to-v3 | 24 | `0x27a21d2e0ff2adea8eebb2782930198589443d267d8a3b85e4dbaf5cefd60cbf` | `0x072750abb653db1ef4a6104008a7b8fef5f679b86d1f3aed481afa6c45e42c55` |
| upgrade-to-v3 | 25 | `0x0a5a0b1bcefaa746db57f7e6d4655a3493db74694298bfd2e6763d28bf3641d4` | `0x070cb2d35d17569399a385b6bdb3ea8c94340e808eeb77eeada5b0f8e5e60ff8` |
| transfer-frozen-balance | 25 | depends on `RECIPIENT`; printed by the script | printed by the script |

The domain hash is `0x207fda37a9586cd3a9aab5723772693b57cb02a1e3c14b545a6f57a6437fcf5c` for every transaction. The nonce-24 upgrade hash was cross-checked against the Safe's own `getTransactionHash` on mainnet.

## 5. After execution

```shell
cast storage 0xE2AD0BF751834f2fbdC62A41014f84d67cA1de2A 0x360894a13ba1a3210667c828492db98dca3e2076cc3735a920a3ca505d382bbc --rpc-url <rpc>
#   → 0x00000000000000000000000084f8973c3ef167bd096b6f85d0ca88633195aee7
cast call 0xE2AD0BF751834f2fbdC62A41014f84d67cA1de2A "balanceOf(address)(uint256)" 0x5227f603C1eE34CE3C06eFe6477003BDfCCB2f8c --rpc-url <rpc>   # → 0 after the transfer
cast call 0xE2AD0BF751834f2fbdC62A41014f84d67cA1de2A "isFrozen(address)(bool)" 0x5227f603C1eE34CE3C06eFe6477003BDfCCB2f8c --rpc-url <rpc>     # → true
cast call 0xE2AD0BF751834f2fbdC62A41014f84d67cA1de2A "owner()(address)" --rpc-url <rpc>                                                        # → 0xf001…BF3A
```

- **Refresh Etherscan's proxy view.** On the proxy's page, use **More options**, then **Is this a proxy?**, then **Verify**.
- **Update the baseline.** Set `LIVE_IMPLEMENTATION` in `test/CalderaToken.mainnet.t.sol` to the V3 address. `CalderaTokenV3MainnetTest` forks the latest block, so pin it to the last pre-upgrade block, as was done for V2.

## Rollback

Import `rollback-to-v2.safe.json` and run the same checklist with `newImplementation` = **`0xFbd4ee3E73744904C5a228262C74d3ed2C5Ec733`**.

- **The rollback keeps everything.** Balances, including any balance already moved, and freeze flags are kept.
- **It removes only `transferFrozenBalance`.** That's covered by `testRollbackToV2PreservesState`.
- **Never roll back to the placeholder `0x5CA1E6a0…`.** It lets anyone upgrade the proxy.

## Lessons applied from the era-erc20 security audit (2026-11-17)

- **Implementation binding (medium):** the Safe file is generated from `CREATE2(salt, keccak256(this build))`, never from an operator-supplied address. Tests and the fork check pin the code identity.
- **Network guard:** the script runs only on chain id 1, and the fork tests replay the exact files. There's no "reuse an address from somewhere" mode.
- **Hashes signers compare:** computed locally from the Safe v1.3.0 typehashes. They're checked against the published V2 hashes (`testLocalSafeHashesMatchPublishedV2Hashes`) and against the live Safe (`testLocalSafeHashMatchesSafe`).
- **Deployer keys:** use `--ledger` or `--account`, never `--private-key` on the command line.
- **`freeze(address(0))` blocks every mint.** V2 accepts it (owner self-DoS), and `freeze` isn't `virtual`, so V3 can't fix it. V3 does refuse `address(0)` as a seizure source. Never freeze `address(0)`.
- **Front-running:** a target that sees a `freeze` in the public mempool can move its funds first. For future freezes, use a private relay or batch the freeze with the transfer. This doesn't apply to `0x5227…`, which is already frozen.
- **`pendingOwner`:** check that it's `address(0)` before and after the upgrade. The script and the fork test assert this.
