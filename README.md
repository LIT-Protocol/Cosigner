# Lit Cosigner

An extra required signer for a Safe treasury that can only refuse or delay. The signer is a key
held in a Lit enclave. It approves a transaction only when the transaction passes the team's own
rules, and the owners can always remove it after a delay.

Watching and enforcement are live on Ethereum, Base and Arbitrum with the action running in the
Lit enclave. The guard contract, signature gate and co-signer integration have undergone internal
security audits; there is no external third-party audit report yet.

## How it works

1. Owners propose and sign in Safe{Wallet}. For an enforced payment, choose **Execute later**
   even when Safe says **fully signed**. That counts the owners. The guard checks a separate
   approval, and gas estimation can fail until it arrives. Do not override the gas limit.
2. The service (`src/server`) sees the proposal and runs the co-signer action for that Safe.
3. The action (`src/action`) runs in the enclave. It recomputes the transaction hash, reads the
   chain from two RPC providers that must agree, simulates the transaction, and applies the policy
   (`src/policy`).
4. If the transaction passes, the action signs an approval. Anyone can post it to the
   `CosignerGuard` contract (`contracts/`), which otherwise blocks execution. An approval lapses
   after a day (an hour for a swap), and the service renews it while the transaction waits.
5. Open **Activity** in Lit Cosigner and click **Check now**. A held payment shows when the
   delay ends. Wait for **Co-signed** and the required owner signatures, then use **Open in Safe**
   to review the transaction and gas estimate again before executing.

The first guard deployment (`0xcd69…5b84`) uses permanent approvals and has no `disable()`.
Its enrolled Safes retain their original action and approval format. Once their exit delay
passes, removal only clears the Safe's guard. Stop watching and add the Safe again to enrol
with the current guard before turning enforcement back on.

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

## Uninstalling

The dashboard walks owners through it: open the Safe's **Enforcement** tab and click **Uninstall
the guard**. It takes two Safe transactions with the exit delay between them, and neither needs
the co-signer.

1. **Start the exit.** The Safe calls `scheduleDisable()` on the guard. It must be a plain call
   with zero value, zero `safeTxGas` and no gas refund.
2. **Wait out the exit delay** chosen when enforcement was turned on. The rules stay enforced
   until it passes. `cancelDisable()` cancels the exit, with co-signer approval.
3. **Remove the guard.** The Safe calls `setGuard(address(0))` on itself, then `disable()` on the
   guard to clear its configuration. If enabling replaced the Safe's fallback handler, the same
   batch puts the original back.

The dashboard only builds these transactions as Transaction Builder files. Owners can make the
same calls from Safe directly if the service is unavailable — see
[EMERGENCY_RECOVERY.md](EMERGENCY_RECOVERY.md) or run `npm run emergency-exit -- <chainId> <safeAddress>`
to inspect on-chain guard status and generate recovery files using only a public RPC.

## The rules

| Rule | What it does |
|---|---|
| New recipient delay | Payments, approvals and calls to addresses the Safe has never dealt with wait (default 24 hours). |
| Outflow limit | Caps the value that may leave in a window (default $250,000 in 24 hours). |
| Unknown DELEGATECALL | Refused unless the target is listed. Safe's MultiSend and MultiSendCallOnly are decoded and their inner calls are checked one by one. A batch that cannot be read in full is always refused. |
| Confirm above | Large payments wait for owner passkey confirmations. Verification is not built yet, so these stay held. |
| Authority delay | Owner, threshold, module, guard and co-signer changes wait (default 48 hours). |
| Swap returns | Calls to contracts marked `swap` must return most of the value they take, by simulation. The share a swap is allowed to lose (10% by default) counts toward the outflow limit whatever the simulation shows, so the limit also caps how much can go through swaps. |

## Browser regression test

Run `npm ci`, `npx playwright install chromium`, then `npm run test:browser`. This needs
`ALCHEMY_API_KEY` in the environment or .env, Anvil, and a local Postgres user with permission
to create a scratch database. Ports 8567 and 8198 must be free.

Chromium signs in with a disposable owner, enrols a Safe, saves a recipient, downloads the
installation batch and checks the queue. The test executes that batch against the deployed
contracts on a Base fork, checks a payment before and after approval, and verifies a second
payment stays held. It also submits and retries a legacy approval on the fork. The local
action reads the fork for both RPCs. A fixture supplies Safe Transaction Service records.
This test spends no live funds. A second Safe uses version 1.5.0 with the original guard to
exercise the old three-argument approval, retry and execution at nonce 2.

### Live browser test on Base

This opt-in test spends real ETH. Give a dedicated test wallet enough Base ETH for gas
and a 0.0000005 ETH payment back to itself. Set `BROWSER_TEST_KEY` and `ALCHEMY_API_KEY`
in a private local environment. Never put the owner key on Railway. Run

```sh
CONFIRM_LIVE_BASE=yes SERVICE_URL=https://cosigner.litprotocol.com npm run test:browser:live
```

Each run creates a new 1-of-1 Safe. Chromium signs in, adds the Safe, saves the test
recipient and downloads the installation file. The harness verifies the batch and submits
it with viem, so the test skips Transaction Builder's import screen. It then drives
app.safe.global with a test wallet, signs the exact payment, chooses **Execute later**,
checks Cosigner, reopens the proposal and executes it. The test checks the guard expiry,
Safe event, nonce, balance and dashboard execution link. Screenshots go in
`dist/browser/<Safe address>/`. The hosted UI can change independently of this repo.

The script leaves the disposable Safe enrolled for inspection. Each enrolment consumes
polling quota. After checking the results, retire the empty test Safe and stop watching
it. Never reuse a retired test Safe for funds.

## Layout

```
contracts/        CosignerGuard and SimHelper (Foundry)
action/releases/  frozen builds of the Lit Action; never edit or delete these
src/policy/       rules: decode a transaction, evaluate it against a policy and facts (pure)
src/facts/        reads chain facts at one block from every provider
src/action/       the Lit Action, and runners (Chipotle, or local for development)
src/safe/         Safe hashing and the Safe Transaction Service client
src/server/       API, sign-in, Postgres storage, polling worker, approval relayer
web/              the dashboard (/app) and the public pages: home, exposure report (/scan), pricing
```

## Public pages

- `/` explains the product. `/pricing` lists the plans and takes access requests, which are stored
  in the `leads` table and, if `LEADS_WEBHOOK_URL` is set, posted to that Slack or Discord channel.
- `/scan?safe=0x…` is the exposure report for any Safe on the three chains. It reads the Safe's
  setup and balances from the chain and its last 100 transactions from the Safe Transaction
  Service (`src/server/scan.ts`). Complete reports are cached for an hour. Partial reports list
  unavailable checks and are fetched again on retry. Both count toward `SCAN_DAILY_LIMIT`.
- Operators can list both with the admin token: `GET /api/admin/leads` and `GET /api/admin/scans`.

## Analytics

Product events go to Lit's PostHog project through `web/lit-analytics.js`, a copy of the shared
module in LIT-Protocol/chipotle (`lit-static/analytics.js`). It shares the `lit_analytics_v1`
visitor cookie with litprotocol.com, sends only the events the code names, loads no remote script,
and never sends a Safe or wallet address in an event. A signed-in owner is identified as
`wallet:0x…`. Events are sent only from `cosigner.litprotocol.com`.

| Event | When |
|---|---|
| `$pageview` | Each public page; `/app/sign-in`, `/app/safes`, `/app/safe` in the dashboard |
| `product_cta_clicked`, `plan_selected` | A link to the dashboard, report, pricing, a plan, or the source |
| `report_viewed`, `report_failed`, `report_link_copied` | The exposure report |
| `access_requested` | The pricing page form |
| `sign_in_started`, `sign_in_completed`, `sign_in_failed` | Wallet sign-in |
| `safe_added`, `policy_saved`, `settings_saved`, `enforcement_plan_downloaded` | The dashboard |
| `safe_enrolled`, `enforcement_enabled`, `enforcement_ended` | Sent by the server (`src/server/analytics.ts`) |

## Deployments

`CosignerGuard` is at `0x77327B3D2d5e8Dc059f103C2f87bBA277AF563c6` on Ethereum, Base
and Arbitrum, deployed with `npm run deploy-guard`.

## Changing the action

A Safe's co-signer key is derived from the exact bytes of its action: the release it enrolled
with, plus its chain, address and guard. Anything under `src/action`, `src/policy`, `src/facts`
or `src/safe/hash.ts` is part of those bytes.

- `npm run release:action` freezes the current build under `action/releases/` and makes it the
  release new Safes enrol with.
- Existing Safes keep the release recorded for them, so their keys do not move.
- Moving an enforcing Safe to a newer release means a new co-signer address, which its owners
  register with `setCosigner` on the guard.

## Develop

```
npm install
npm run build:contracts      # needs Foundry; refreshes src/generated/contracts.ts
npm run build:action         # bundles dist/action.template.js (not yet a release)
npm test                     # unit tests, plus an end-to-end run on a local chain (needs anvil)
npm run test:contracts       # Foundry tests for the guard
```

Evaluate a real Safe's queue from the command line (needs the keys in `.env`):

```
npm run check -- 1 0xYourSafe                # what is queued now
npm run check -- 1 0xYourSafe --executed 5   # replay its last five transactions
npm run enclave-check -- 1 0xYourSafe        # the enclave key is stable, per-Safe, and signs its verdicts
```

Run the service and open http://localhost:8080:

```
createdb cosigner_dev
cp .env.example .env         # fill it in
npm run dev
```

Run a full enforcement pass on a real chain, with a small test Safe owned by
`DEPLOYER_PRIVATE_KEY` (the service must be running with `RELAYER_PRIVATE_KEY` set):

```
npm run live-enforce -- 8453
```

## Deploy

The `Dockerfile` builds the dashboard and starts the service. It needs a Postgres database and the
variables in `.env.example`. Migrations run at start. `GET /health` answers when it is up; set it as the
service's health check path in Railway's settings.

Watch polls every five minutes by default. Owners can also use **Check now**. Enforcement is open
for any Safe on a chain with a configured guard.

At five-minute polling, each enrolled Safe uses about 8,640 queue requests per 30 days.
`MAX_SAFES_TOTAL` defaults to four across all chains, leaving room on the 50,000-request
plan for scans, history and manual checks. Set it to zero to pause new enrollments.
Existing Safes keep polling and their owners can still access them at capacity.
`GET /api/admin/quota` shows enrollment counts and the latest Safe API quota headers
(`resetsAt` is in Unix milliseconds). The server logs warnings at 80%, 95% and 100% usage
and sends them to `OPS_WEBHOOK_URL`, falling back to `LEADS_WEBHOOK_URL`. Once the provider
reports zero remaining requests, the server waits for the quota reset.

Verdict alerts are queued in Postgres alongside the latest decision. A failed webhook shows
a warning in Activity and retries on a subsequent poll after at least one minute. Replacing
the webhook redirects retries. Removing it clears pending alerts.

Set `WATCH_MONITOR_SAFE` to one enrolled test Safe (`chainId:0xAddress`). After a successful
queue poll, the worker evaluates a zero-value simulated transaction in Lit at most once every
15 minutes. It uses the current release, two RPC providers and a guardless policy evaluation.
The check works with an empty queue. `GET /health/watch` returns 503 until the first expected
verdict and when the last one is older than 15 minutes plus three poll intervals (30 minutes
by default). Keep the Railway startup check on `/health`. A scheduled GitHub Actions check
reads `/health/watch` every 15 minutes and posts failures to `COSIGNER_OPERATOR_WEBHOOK`,
a repository Actions secret containing the operator Slack or Discord webhook.

Supported chains: Ethereum, Base, Arbitrum.

While enforcement is on, a Safe cannot sign messages off-chain (EIP-1271). Its owners' signatures on
a message, such as a token `permit`, never pass a guard, so turning enforcement on also installs
`SignatureGate` (`contracts/src/SignatureGate.sol`) as the Safe's fallback handler. It answers "not
valid" to every signature check while the guard is enforcing and hands everything else to Safe's
own handler. It covers Safes using the stock 1.3.0 or 1.4.1 handler; the dashboard says so when a
Safe uses another.

Works with Safe 1.3.0 and later. Modules already enabled on a Safe bypass transaction guards
(including on Safe 1.5, which uses a separate module guard slot), so check a Safe's modules before
relying on this.

## License

MIT
