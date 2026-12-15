# Runbook: upgrade ERA to `CalderaTokenV2`

**Status:** executed. The proxy points at V2 since block 26302097 (Safe nonce 22, tx `0x8bca826e1e0105893afd7baeb281cf8978ce6d4d7877fec47693b532122091c9`). The audited source was [`src/CalderaTokenV2.sol`](../src/CalderaTokenV2.sol), SHA-256 `8b0ce024f062a23f98b30e969b1f9ce185063fbac3e0db65651b9ea482e6a36f`. The next upgrade is [`UPGRADE-TO-V3.md`](UPGRADE-TO-V3.md).

| | Address |
|---|---|
| ERA token (proxy) | `0xE2AD0BF751834f2fbdC62A41014f84d67cA1de2A` |
| Owner Safe (3-of-4) | `0xf001A29287d960e4cBDdb5ebbe8289a1a5CDBf3A` |
| Current implementation (V1) | `0x1a91cAf199a6B309d9C74a9b43AeD8C6674D6e43` |
| New implementation (V2), deployed | `0xFbd4ee3E73744904C5a228262C74d3ed2C5Ec733` |

| File | Use |
|---|---|
| [`upgrade-to-v2.safe.json`](upgrade-to-v2.safe.json) | The upgrade, for Safe Transaction Builder |
| [`rollback-to-v1.safe.json`](rollback-to-v1.safe.json) | The rollback, if needed |

The V2 address is deterministic. The implementation is deployed with CREATE2 through the standard deployer (`0x4e59b44847b379578588920cA78FbF26c0B4956C`), so the address depends only on the exact compiled code. Anyone who deploys this code gets this address, and any change to the code would produce a different one.

## 1. Pre-flight

- **Rerun the tests.** Run `MAINNET_RPC_URL=<rpc> forge test`; everything should pass. The fork tests replay the exact transactions in both Safe files as the owner Safe. They check that only the implementation slot changes, that balances and other state are preserved, that freezing works, and that the rollback works.
- **If the auditors requested code changes,** rerun the script without `--broadcast` to regenerate the address and Safe files:

  ```shell
  forge script script/UpgradeToV2.s.sol:UpgradeToV2Script --rpc-url <rpc>
  ```

  `test/UpgradeToV2.t.sol` fails if the Safe files don't match the current build. Rerunning the script only changes `createdAt` if the code hasn't changed.
- **Check the Safe's queue.** The hashes below assume the upgrade is nonce 22. If other transactions get queued first, recompute them (§4).

## 2. Deploy the implementation

**Done.** Deployed on 2026-10-29 in block 26301503, tx [`0x142be3a71797ae6b76d160577ee77d894c7e49da1ea7a15eab4a98cb1de2d6f6`](https://etherscan.io/tx/0x142be3a71797ae6b76d160577ee77d894c7e49da1ea7a15eab4a98cb1de2d6f6), from the throwaway deployer `0xe80b7A83dA3219BB2367A89ADe77907B6A54F0BC`. The on-chain code is byte-for-byte identical to the repo build. Sourcify and [Etherscan](https://etherscan.io/address/0xFbd4ee3E73744904C5a228262C74d3ed2C5Ec733#code) both report an exact match. If the audit leads to code changes, redeploy: the new code gets a new address.

Any wallet can deploy; it doesn't need to be a Safe signer. This takes about 4M gas.

```shell
forge script script/UpgradeToV2.s.sol:UpgradeToV2Script --rpc-url <rpc> --broadcast --ledger   # or --account <keystore>
```

- **Safe to rerun.** The script skips deployment if the code is already at the address. If someone else deploys it first, it's the same code at the same address.
- **The implementation can't be hijacked.** Its constructor disables initializers, and UUPS rejects upgrade calls made directly on an implementation.

Verify the source, so the Safe UI and Etherscan show decoded calls. Both should be exact matches, because `foundry.toml` pins the compiler settings:

```shell
forge verify-contract 0xFbd4ee3E73744904C5a228262C74d3ed2C5Ec733 src/CalderaTokenV2.sol:CalderaTokenV2 --chain mainnet --verifier sourcify
forge verify-contract 0xFbd4ee3E73744904C5a228262C74d3ed2C5Ec733 src/CalderaTokenV2.sol:CalderaTokenV2 --chain mainnet --etherscan-api-key <key>
```

With forge 0.2.0, neither command works: it targets older Sourcify and Etherscan APIs that are no longer served. Either use a newer Foundry, or generate the standard compiler input and submit it to each service's current API. That's how this deployment was verified:

```shell
forge verify-contract <address> src/CalderaTokenV2.sol:CalderaTokenV2 --chain mainnet --show-standard-json-input > input.json

# Etherscan (V2 API); then poll action=checkverifystatus&guid=<result>
curl -X POST "https://api.etherscan.io/v2/api?chainid=1" \
  --data-urlencode "apikey=$ETHERSCAN_API_KEY" --data-urlencode "module=contract" --data-urlencode "action=verifysourcecode" \
  --data-urlencode "contractaddress=<address>" --data-urlencode "codeformat=solidity-standard-json-input" \
  --data-urlencode "contractname=src/CalderaTokenV2.sol:CalderaTokenV2" --data-urlencode "compilerversion=v0.8.26+commit.8a97fa7a" \
  --data-urlencode "constructorArguements=" --data-urlencode "sourceCode@input.json"

# Sourcify (v2 API); then poll GET /server/v2/verify/<verificationId>
jq -n --slurpfile i input.json '{stdJsonInput: $i[0], compilerVersion: "0.8.26+commit.8a97fa7a", contractIdentifier: "src/CalderaTokenV2.sol:CalderaTokenV2"}' \
  | curl -X POST -H 'content-type: application/json' --data @- https://sourcify.dev/server/v2/verify/1/<address>
```

Then rerun `forge test`. With the implementation on mainnet, the fork tests use the deployed contract instead of a simulated one.

## 3. Propose the Safe transaction

1. In Safe{Wallet}, open the Safe, then go to **Apps**, then **Transaction Builder**.
2. Drag in `upgrade-to-v2.safe.json`, then choose **Create batch**, then **Send batch**.
3. The batch has a single call, so it's proposed as a direct call to the token. If the Safe UI instead shows a MultiSend, the hashes below won't match. Stop and investigate.

## 4. Signer checklist (each signer)

Before signing, confirm in the Safe UI:

- [ ] **To:** `0xE2AD0BF751834f2fbdC62A41014f84d67cA1de2A`. **Value:** 0. **Operation:** Call, not DelegateCall.
- [ ] **Method:** `upgradeToAndCall`, with `newImplementation` = `0xFbd4ee3E73744904C5a228262C74d3ed2C5Ec733` and `data` = `0x` (empty).
- [ ] `safeTxGas`, `baseGas` and `gasPrice` are 0, and `gasToken` and `refundReceiver` are `0x0000…0000`.
- [ ] **Nonce:** 22, or recompute the hashes below.
- [ ] `0xFbd4…c733` is verified on Etherscan as `CalderaTokenV2`.
- [ ] Optionally, run the Safe UI's **Simulate**.
- [ ] Your hardware wallet shows these hashes:

| Nonce | Domain hash | Message hash | Safe tx hash |
|---|---|---|---|
| 22 | `0x207fda37a9586cd3a9aab5723772693b57cb02a1e3c14b545a6f57a6437fcf5c` | `0x0f28516404ff06a42cdff6411719c58aab81c07edd258a399e612aec6857bce0` | `0x7892a5efe874b91f3817833f730648e058c9f5893a83a134a24772e83f045690` |
| 23 | same | `0x8577e2ebd5e94e5142a2b14f4ad05f90f04e74658cd0b44c12de6a78253b5b96` | `0xa64a84d0a18d19d5f39c4774dd3091a518cb94ad014f929f15cbf8b98b26be83` |

To recompute the Safe tx hash for another nonce, ask the Safe contract itself:

```shell
cast call 0xf001A29287d960e4cBDdb5ebbe8289a1a5CDBf3A \
  "getTransactionHash(address,uint256,bytes,uint8,uint256,uint256,uint256,address,address,uint256)(bytes32)" \
  0xE2AD0BF751834f2fbdC62A41014f84d67cA1de2A 0 $(jq -r '.transactions[0].data' upgrade/upgrade-to-v2.safe.json) \
  0 0 0 0 0x0000000000000000000000000000000000000000 0x0000000000000000000000000000000000000000 <nonce> --rpc-url <rpc>
```

## 5. After execution

```shell
cast storage 0xE2AD0BF751834f2fbdC62A41014f84d67cA1de2A 0x360894a13ba1a3210667c828492db98dca3e2076cc3735a920a3ca505d382bbc --rpc-url <rpc>
#   → 0x000000000000000000000000fbd4ee3e73744904c5a228262c74d3ed2c5ec733
cast call 0xE2AD0BF751834f2fbdC62A41014f84d67cA1de2A "isFrozen(address)(bool)" 0xf001A29287d960e4cBDdb5ebbe8289a1a5CDBf3A --rpc-url <rpc>   # → false
cast call 0xE2AD0BF751834f2fbdC62A41014f84d67cA1de2A "owner()(address)" --rpc-url <rpc>         # → 0xf001…BF3A
cast call 0xE2AD0BF751834f2fbdC62A41014f84d67cA1de2A "totalSupply()(uint256)" --rpc-url <rpc>   # → unchanged (1e27 today)
```

- **Refresh Etherscan.** On the proxy's page, use **More options**, then **Is this a proxy?**, then **Verify**, so it shows the V2 functions.
- **Expect one test to fail.** `CalderaTokenMainnetTest` checks that the proxy points at V1, so it fails after the upgrade by design. Update it to make V2 the new baseline.

## Rollback

Import `rollback-to-v1.safe.json` the same way and run the same checklist. The only difference is that `newImplementation` must be **`0x1a91cAf199a6B309d9C74a9b43AeD8C6674D6e43`**.

| Nonce | Message hash | Safe tx hash |
|---|---|---|
| 22 | `0x2fc594b87355fb8b7fbc0e2d47384a3417699ac54499c97083dc3ed79bc32ee7` | `0x05a8c13e28c9b73e59b594bd13de563cddbf21ea9563c1d4f4ce7d9edd2929b0` |
| 23 (right after the upgrade) | `0x899088af42cc3ae554af1d459dd8b5ff568bda359936d77742d71818385d37a2` | `0x5fd72614fd1ade5701668fea5d3de627bed74115e20a8f4e411ed7efd859d41e` |

- **Balances are untouched.** All token state lives in the proxy, and only the implementation pointer changes; this is tested on a fork.
- **Freeze flags persist.** V1 ignores them, but re-applying V2 brings them back. Unfreeze accounts before rolling back if that's not wanted.
- **Never roll back to the placeholder `0x5CA1E6a0…`.** It's still on-chain and is a valid upgrade target, but it has no token logic and lets anyone upgrade the proxy.
