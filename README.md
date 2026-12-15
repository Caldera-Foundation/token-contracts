## Rollup Token Contracts

Caldera Foundation token contracts.

See `Zellic_audit_report.pdf` for audit report.

### `CalderaToken.sol` (deployed)

The ERA token as deployed on Ethereum mainnet. Use this file as the starting point for upgrades.

| | Address |
|---|---|
| Proxy (`ERC1967Proxy`) | [`0xe2ad0bf751834f2fbdc62a41014f84d67ca1de2a`](https://etherscan.io/token/0xe2ad0bf751834f2fbdc62a41014f84d67ca1de2a) |
| Implementation (`CalderaToken`) | [`0x1a91cAf199a6B309d9C74a9b43AeD8C6674D6e43`](https://etherscan.io/address/0x1a91cAf199a6B309d9C74a9b43AeD8C6674D6e43) |

The source is copied verbatim from the [Sourcify verification](https://sourcify.dev/#/lookup/0x1a91cAf199a6B309d9C74a9b43AeD8C6674D6e43). With the compiler settings in `foundry.toml`, it compiles to exactly the bytecode on mainnet. Don't edit it, even for formatting, because any change alters the metadata hash. Put new versions in a new file instead.

Differences from `RollupToken.sol`:

- Ownership uses `Ownable2StepUpgradeable`: a new owner must call `acceptOwnership()`.
- It was deployed behind `CalderaTokenPlaceholder` (to mine a vanity proxy address), then upgraded and set up in one `upgradeToAndCall` using `reinitialize(...)` (`reinitializer(2)`). That call minted `airdropSupply` to `airdropVault` and `lockedSupply` to `tx.origin`. Any initializer in the next upgrade must use `reinitializer(3)` or higher.

To check that the build still matches mainnet:

```shell
$ MAINNET_RPC_URL=<your_rpc_url> forge test --match-contract CalderaTokenMainnetTest
```

These tests are skipped when `MAINNET_RPC_URL` isn't set.

### `CalderaTokenV2.sol` (deployed)

Live since block 26302097: the proxy points at `0xFbd4ee3E73744904C5a228262C74d3ed2C5Ec733`.

Inherits `CalderaToken` unchanged and adds owner-only `freeze(account)` and `unfreeze(account)`, plus a public `isFrozen(account)` view. Tokens can't leave a frozen account, by `transfer` or `transferFrom`. A frozen account can still receive tokens, approve, and delegate, and its voting power is unchanged.

The existing storage is unchanged. `isFrozen` takes slot 2, which is empty on mainnet, so the upgrade needs no initializer. Later versions should inherit from `CalderaTokenV2` so slot 2 stays reserved.

To upgrade, follow the runbook in [`upgrade/README.md`](upgrade/README.md). It covers the deterministic implementation address (`0xFbd4ee3E73744904C5a228262C74d3ed2C5Ec733`), ready-to-import Safe Transaction Builder files for the upgrade and the rollback, a signer checklist with the expected transaction hashes, and post-upgrade checks.

`test/CalderaTokenV2.mainnet.t.sol` replays the exact transactions in those Safe files as the owner Safe on a mainnet fork. It checks that only the implementation slot changes, that existing state is preserved, that freezing works, and that rollback works.

### `CalderaTokenV3.sol` (proposed upgrade)

Inherits `CalderaTokenV2` unchanged and adds owner-only `transferFrozenBalance(account, to)`. It moves the whole balance of a frozen account to `to`, and updates balances, total supply and vote checkpoints as a normal transfer would. The account stays frozen. V3 adds no state and needs no initializer.

Review notes are in [`AUDIT_PREP_V3.md`](AUDIT_PREP_V3.md). To upgrade, follow [`upgrade/UPGRADE-TO-V3.md`](upgrade/UPGRADE-TO-V3.md). `script/UpgradeToV3.s.sol` deploys V3 with CREATE2 at the deterministic address `0x84f8973C3Ef167BD096B6F85d0CA88633195Aee7`. It also writes the Safe Transaction Builder files and prints the signer hashes, which it computes locally. The Safe file and hash helpers live in `script/SafeTxBuilder.sol`, for reuse in later upgrades.

Tests:
- `test/CalderaTokenV3.t.sol` reruns every V1 and V2 test on V3 and adds the V3 tests.
- `test/UpgradeToV3.t.sol` checks that the Safe files match the build, and checks the hash code against known answers.
- `test/CalderaTokenV3.mainnet.t.sol` replays the Safe files on a mainnet fork.

### `RollupToken.sol`

Pre-deployment version of the token, kept for reference. It isn't what's deployed on mainnet (see above).

Upgradeable ERC20 token with voting and delegation (via `ERC20Votes`) and gasless approvals (via `ERC20Permit`). Also allows a configurable amount of inflation annually, up to owner's discretion. Based on [$ENS](https://etherscan.io/token/0xc18360217d8f7ab5e7c516566761ea12ce7f9d72).

Before deployment, the constants `MAX_SUPPLY` and `INITIAL_MINT_CAP_BIPS` should be reviewed and updated if necessary.

### `Airdrop.sol`

Airdrop contract for distributing tokens. Uses Merkle trees for efficient proof of inclusion (one tree for addresses, one for Github handles). Based on the [AltLayer airdrop contract](https://etherscan.io/address/0x8e2dd9bfe5214fb52882b360b8198a68ebd208ff).

To verify GitHub account ownership, we require users to authenticate with GitHub via OAuth through a separate backend server (which we can provide to customers). The backend server holds a secret private key. Once the backend server verifies that the user has authenticated with GitHub successfully, it signs a message (using the secret private key) containing the user's (unchecksummed) Ethereum address and lowercased GitHub username.

> Note: to generate the GitHub account ownership verification messages in `getGithubClaimVerificationMessage` in `Airdrop.sol`, we use Solidity's `Strings.toHexString` function to convert an `address` to an (unchecksummed) hex string. On the other hand, leaves in the actual address Merkle tree use the raw bytes of the `address` (specifically, OpenZeppelin's implementation takes an address string and ABI encodes it). Note also that leaves in the GitHub Merkle tree use lowercased usernames.

The user can send the signed message they get from the backend server to the `Airdrop` contract, which then verifies the authenticity of the signature (by checking that the recovered address matches the address corresponding to the backend's secret private key). If verification is successful, the contract transfers the associated GitHub-based allocation to the sender.

This setup is secure as long as the private key that can sign the message containing the user's Ethereum address and GitHub username is not leaked outside of the backend server, and our GitHub OAuth client secret is not leaked.

## Usage

### Install dependencies

```shell
$ pnpm install
$ forge install
```

### Build

```shell
$ forge build
```

### Test

```shell
$ forge test
```

### Format

```shell
$ forge fmt
```

### Gas Snapshots

```shell
$ forge snapshot
```

### Deploy

```shell
$ forge script script/Deploy.s.sol:DeployScript --rpc-url <your_rpc_url> --private-key <your_private_key>
```
