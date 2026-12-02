# Lit Cosigner

An extra required signer for a Safe treasury that can only refuse or delay. The signer is a key
held in a Lit enclave. It approves a transaction only when the transaction passes the team's own
rules, and the owners can always remove it after a delay.

Status: early. Monitor mode works end to end, with the action running in the Lit enclave. The guard contract is written and tested but has not
been audited or deployed, so nothing here should protect real funds yet.

## How it works

1. Owners propose and sign in Safe{Wallet} as usual.
2. The service (`src/server`) sees the proposal and runs the co-signer action for that Safe.
3. The action (`src/action`) runs in the enclave. It recomputes the transaction hash, reads the
   chain from two RPC providers that must agree, simulates the transaction, and applies the policy
   (`src/policy`).
4. If the transaction passes, the action signs an approval. Anyone can post it to the
   `CosignerGuard` contract (`contracts/`), which otherwise blocks execution.

What keeps this honest:

- **The key belongs to the code.** The action's key is derived from the hash of its code, and each
  Safe's action has that Safe's address written into it. Changing a line changes the key.
- **The policy is fixed on-chain.** The guard stores the policy hash, and only the Safe can change
  it. The action refuses to approve under any other policy.
- **The service is not trusted.** It supplies history and evidence, and the action checks all of it
  against the chain. The Safe's nonce says how many transactions ran in the limit window, so none
  can be left out. Holds are timed by receipts the action signs itself.
- **Only the front of the queue is signed.** Nothing else can execute between the decision and its
  use, so limits can be computed from the chain alone.
- **The owners can leave.** `scheduleDisable()` needs no co-signer approval. After the exit delay
  the guard lets everything through.

## The rules

| Rule | What it does |
|---|---|
| New recipient delay | Payments, approvals and calls to addresses the Safe has never dealt with wait (default 24 hours). |
| Outflow limit | Caps the value that may leave in a window (default $250,000 in 24 hours). |
| Unknown DELEGATECALL | Refused unless the target is listed. Safe's MultiSendCallOnly is decoded and its inner calls are checked one by one. |
| Confirm above | Large payments wait for owner passkey confirmations. Verification is not built yet, so these stay held. |
| Authority delay | Owner, threshold, module, guard and co-signer changes wait (default 48 hours). |
| Swap returns | Calls to contracts marked `swap` must return most of the value they take, by simulation. |

## Layout

```
contracts/   CosignerGuard and SimHelper (Foundry)
src/policy/  rules: decode a transaction, evaluate it against a policy and facts (pure)
src/facts/   reads chain facts at one block from every provider
src/action/  the Lit Action, and runners (Chipotle, or local for development)
src/safe/    Safe hashing and the Safe Transaction Service client
src/server/  API, Postgres storage and the polling worker
```

## Develop

```
npm install
npm run build:contracts      # needs Foundry; refreshes src/generated/contracts.ts
npm run build:action         # bundles dist/action.template.js
npm test                     # unit tests, plus an end-to-end run on a local chain (needs anvil)
npm run test:contracts       # Foundry tests for the guard
```

Evaluate a real Safe's queue from the command line (needs the keys in `.env`):

```
npm run check -- 1 0xYourSafe                # what is queued now
npm run check -- 1 0xYourSafe --executed 5   # replay its last five transactions
npm run enclave-check -- 1 0xYourSafe        # the enclave key is stable, per-Safe, and signs its verdicts
```

Run the service:

```
createdb cosigner_dev
cp .env.example .env         # fill in the keys and ADMIN_TOKEN
npm run dev
curl -H "authorization: Bearer $ADMIN_TOKEN" -H 'content-type: application/json' \
  -d '{"chainId":1,"address":"0xYourSafe"}' localhost:8080/api/safes
```

Supported chains: Ethereum, Base, Arbitrum.

Works with Safe 1.3.0 and later. On versions before 1.5, modules already enabled on a Safe are not
subject to any guard, so check a Safe's modules before relying on this.

## License

MIT
