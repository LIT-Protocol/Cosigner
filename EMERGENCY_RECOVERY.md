# Emergency Recovery (Uninstalling Without Lit Cosigner)

Your Safe owners **never** depend on Lit Protocol, the Lit enclave, or `cosigner.litprotocol.com` to regain full control of your Safe. The exit path is enforced directly by the immutable `CosignerGuard` smart contract on-chain.

## Contract Addresses (Ethereum, Base, and Arbitrum)

| Contract | Address | Has `disable()`? |
|---|---|---|
| Current `CosignerGuard` (v4) | `0x77327B3D2d5e8Dc059f103C2f87bBA277AF563c6` | Yes |
| Legacy `CosignerGuard` (v3) | `0x72f6b6b2388be86137012d7e51b97294bda87490` | No |
| Legacy `CosignerGuard` (v2) | `0x95f651dfcc1037bfd1f63ff9d0229b88ca8f5167` | No |
| Legacy `CosignerGuard` (v1) | `0xCD693Eb5E7d3A6303b3CabBBFe191B26081B5B84` | No |

### `SignatureGate` Fallback Handlers

If your Safe's fallback handler matches a `SignatureGate` below, restore the corresponding stock `CompatibilityFallbackHandler` in Step 3:

| Guard | `SignatureGate` Address | Restore Stock Handler |
|---|---|---|
| v4 (`0x7732…63c6`) — Safe 1.3.0 canonical | `0x94d31BA31bC1d0C4be30AfaBFb931B940938331e` | `0xf48f2B2d2a534e402487b3ee7C18c33Aec0Fe5e4` |
| v4 (`0x7732…63c6`) — Safe 1.3.0 EIP-155 | `0xca11D1C6ce621C1B430F2DBe8e978dc4034819F5` | `0x017062a1dE2FE6b99BE3d9d37841FeD19F573804` |
| v4 (`0x7732…63c6`) — Safe 1.4.1 | `0xD2C26A7f6F3F2c40c2f537891F64ed8f641E9306` | `0xfd0732Dc9E303f09fCEf3a7388Ad10A83459Ec99` |
| v3 (`0x72f6…7490`) — Safe 1.3.0 canonical | `0x5a95deb94564484e464cde08f6f50f7113479d32` | `0xf48f2B2d2a534e402487b3ee7C18c33Aec0Fe5e4` |
| v3 (`0x72f6…7490`) — Safe 1.3.0 EIP-155 | `0x74e91c3baad5d85b3b660372af9d37fd175923a2` | `0x017062a1dE2FE6b99BE3d9d37841FeD19F573804` |
| v3 (`0x72f6…7490`) — Safe 1.4.1 | `0xd72d5926d863e68f6a8a30bc16b366028f9c78a4` | `0xfd0732Dc9E303f09fCEf3a7388Ad10A83459Ec99` |
| v2 (`0x95f6…5167`) — Safe 1.3.0 canonical | `0x926fe0300ab7e8c3deee0f3d0a517da65fd561a7` | `0xf48f2B2d2a534e402487b3ee7C18c33Aec0Fe5e4` |
| v2 (`0x95f6…5167`) — Safe 1.3.0 EIP-155 | `0x9e1808aca5b1c1d1b99aaa9fb48fb6929c69a6cd` | `0x017062a1dE2FE6b99BE3d9d37841FeD19F573804` |
| v2 (`0x95f6…5167`) — Safe 1.4.1 | `0x8148cd2c6802539b508b7bc625928cb0dc46da30` | `0xfd0732Dc9E303f09fCEf3a7388Ad10A83459Ec99` |

## Option A: Generate Recovery Files Locally (No Cosigner Server Required)

From a clone of this repository (talks only to a public or custom RPC):

```sh
npm run emergency-exit -- <chainId> <safeAddress>
# Example (Base = 8453, Ethereum = 1, Arbitrum = 42161):
npm run emergency-exit -- 8453 0xYourSafeAddress
```

This verifies the chain ID, reads your Safe's live on-chain nonce and installed guard (v1–v4) directly at one block, runs a live `eth_call` dry-run when the RPC supports state overrides, and writes checksummed Safe Transaction Builder JSON files into `dist/emergency-exit/` (even if preflight cannot run).

## Option B: Manual Recovery Directly in Safe{Wallet}

### Step 1: Start the Exit Timer at the Safe's Current On-Chain Nonce (No Co-signer Needed)

Open **Transaction Builder** inside `app.safe.global` for your Safe and create a **single standalone transaction** (do **not** bundle it with any other calls):

- **To**: the `CosignerGuard` address installed on your Safe (see table above)
- **ETH Value**: `0`
- **Custom Hex Data**: `0x23dc6d9a` (`scheduleDisable()`)
- **Operation**: `0` (plain `Call` — never wrapped in `MultiSend`)
- **Nonce (CRITICAL if transactions are queued)**: Safe executes nonces strictly in order. If a refused or held transaction is sitting at your Safe's current on-chain nonce `N`, Safe{Wallet} defaults new proposals to `N + 1`, which **cannot execute** while `N` is blocked. Click **Edit** on the Safe nonce before signing and set it explicitly to your Safe's current on-chain nonce `N` so `scheduleDisable()` replaces the blocked transaction.
- **Advanced parameters**: leave `safeTxGas = 0` and `gasPrice = 0`

Sign with your Safe owners and execute. This transaction is exempt from co-signer approval on-chain.

### Step 2: Wait for the Exit Delay

Your Safe's exit delay is between **1 and 30 days** (bounded by `MIN_EXIT_DELAY` and `MAX_EXIT_DELAY` in the contract). You can read the exact unlock timestamp directly on-chain by calling `config(yourSafeAddress)` on the guard contract (`disableAt`, in Unix seconds).

> **Important security note before the timer expires:** Once `block.timestamp >= disableAt`, `CosignerGuard` stops blocking *all* transactions. Any previously fully-signed transaction still sitting in Safe's queue — including a previously blocked payment or a previously signed `cancelDisable()` call (which would reactivate enforcement!) — can be executed by anyone who holds those owner signatures. Execute Step 3 promptly at the current on-chain nonce (or cancel/replace any old signed nonces) as soon as the delay ends.

As soon as `block.timestamp >= disableAt`:
- `guard.enforcing(yourSafe)` returns `false`.
- `CosignerGuard.checkTransaction` lets **every** Safe transaction execute with owner signatures alone.
- `SignatureGate` (if installed) immediately stops blocking EIP-1271 off-chain signatures.

### Step 3: Remove the Guard and Restore Your Fallback Handler

Once `block.timestamp >= disableAt`, execute a Safe Transaction Builder batch at the Safe's current on-chain nonce with:

1. **Remove guard**: call your own Safe address with `setGuard(0x0000000000000000000000000000000000000000)`
   - Hex data: `0xe19a9dd90000000000000000000000000000000000000000000000000000000000000000`
2. **Clear guard config** *(v4 guard `0x7732…63c6` only; **skip** for legacy v1/v2/v3 guards which do not implement `disable()`)*: call `0x77327B3D2d5e8Dc059f103C2f87bBA277AF563c6` with `disable()`
   - Hex data: `0x2f2770db`
3. **Restore fallback handler** *(only if your Safe uses one of the `SignatureGate` addresses above)*: call your own Safe address with `setFallbackHandler(<stock handler address from table above>)`

## Nested Safes (When an Owner of Your Safe Is Another Safe)

If Safe A is an owner of Safe B and **both** use Cosigner + `SignatureGate`:
1. Exit Safe A first (Step 1 at Safe A's current on-chain nonce → wait Safe A's exit delay).
2. Once Safe A is free, have Safe A call `SafeB.approveHash(scheduleDisableTxHash)` (on-chain pre-approved signature `v = 1`) and execute Safe B's `scheduleDisable()` transaction at Safe B's current on-chain nonce.
3. Wait Safe B's exit delay, then remove Safe B's guard.
