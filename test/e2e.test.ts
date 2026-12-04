// End to end on a local chain: a real Safe 1.4.1, the real CosignerGuard, and the bundled action.
// Needs `anvil` on the PATH and `npm run build:contracts && npm run build:action` to have run.
import assert from 'node:assert/strict';
import { spawn, spawnSync, type ChildProcess } from 'node:child_process';
import { existsSync, readFileSync } from 'node:fs';
import { after, before, test } from 'node:test';
import {
  createPublicClient,
  createTestClient,
  createWalletClient,
  encodeFunctionData,
  http,
  parseAbi,
  parseEther,
  parseEventLogs,
  zeroAddress,
  type Hex,
} from 'viem';
import { privateKeyToAccount } from 'viem/accounts';
import { mainnet } from 'viem/chains';
import { localRunner } from '../src/action/runner.js';
import { policyHash, txToJson } from '../src/policy/canonical.js';
import type { Address, Policy, SafeTx } from '../src/policy/types.js';
import { safeTxHash } from '../src/safe/hash.js';

const artifact = (path: string) => `contracts/out/${path}`;
const ready =
  spawnSync('anvil', ['--version']).status === 0 &&
  existsSync(artifact('Safe.sol/Safe.json')) &&
  existsSync('dist/action.template.js');

const PORT = 8599;
const RPC = `http://127.0.0.1:${PORT}`;
// anvil's well-known development keys
const KEYS = [
  '0xac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80',
  '0x59c6995e998f97a5a0044966f0945389dc9e86dae88c7a8412f4603b6b78690d',
  '0x5de4111afa1a4b94908f83103eb1f1706367c2e68ca870fc3fb9a804cdab365a',
] as const;
const owners = KEYS.map((k) => privateKeyToAccount(k)).sort((a, b) => (a.address.toLowerCase() < b.address.toLowerCase() ? -1 : 1));
const deployer = privateKeyToAccount(KEYS[0]);
const VENDOR = '0x00000000000000000000000000000000000be1d0' as Address;
const STRANGER = '0x0000000000000000000000000000000000057a26' as Address;

const chain = { ...mainnet, rpcUrls: { default: { http: [RPC] } } };
const pub = createPublicClient({ chain, transport: http(RPC) });
const wallet = createWalletClient({ chain, transport: http(RPC), account: deployer });
const testClient = createTestClient({ chain, transport: http(RPC), mode: 'anvil' });

const safeAbi = parseAbi([
  'function setup(address[] owners, uint256 threshold, address to, bytes data, address fallbackHandler, address paymentToken, uint256 payment, address paymentReceiver)',
  'function execTransaction(address to, uint256 value, bytes data, uint8 operation, uint256 safeTxGas, uint256 baseGas, uint256 gasPrice, address gasToken, address refundReceiver, bytes signatures) payable returns (bool)',
  'function setGuard(address guard)',
  'function nonce() view returns (uint256)',
]);
const factoryAbi = parseAbi([
  'function createProxyWithNonce(address singleton, bytes initializer, uint256 saltNonce) returns (address proxy)',
  'event ProxyCreation(address indexed proxy, address singleton)',
]);
const guardAbi = parseAbi([
  'function setup(address cosigner, bytes32 policyHash, uint32 exitDelay)',
  'function approve(address safe, bytes32 safeTxHash, uint64 validUntil, bytes signature)',
  'function enforcing(address safe) view returns (bool)',
]);

let anvil: ChildProcess;
let safe: Address;
let guard: Address;
let policy: Policy;
const executed: { tx: ReturnType<typeof txToJson>; executionTxHash: Hex }[] = [];

// The action only talks to its two fixed RPC hostnames. Point both at the local chain.
const fetchToAnvil: typeof fetch = (url, init) => {
  const u = String(url);
  assert.ok(/^https:\/\/(eth-mainnet\.g\.alchemy\.com|mainnet\.infura\.io)\//.test(u), `unexpected host ${u}`);
  return fetch(RPC, init);
};
const runner = localRunner({ fetch: fetchToAnvil, template: readFileSync('dist/action.template.js', 'utf8') });
const rpc = { alchemy: 'testkey-alchemy', infura: 'testkey-infura' };

async function deploy(path: string): Promise<Address> {
  const { bytecode } = JSON.parse(readFileSync(artifact(path), 'utf8'));
  const hash = await wallet.sendTransaction({ data: bytecode.object as Hex });
  const receipt = await pub.waitForTransactionReceipt({ hash });
  return receipt.contractAddress!;
}

function safeTx(over: Partial<SafeTx>, nonce: bigint): SafeTx {
  return {
    to: zeroAddress,
    value: 0n,
    data: '0x',
    operation: 0,
    safeTxGas: 0n,
    baseGas: 0n,
    gasPrice: 0n,
    gasToken: zeroAddress,
    refundReceiver: zeroAddress,
    nonce,
    ...over,
  };
}

/** Signs with two owners and sends execTransaction. Records the result as history. */
async function execute(tx: SafeTx): Promise<Hex> {
  const hash = safeTxHash(1, safe, tx);
  const sigs = await Promise.all(owners.slice(0, 2).map((o) => o.sign({ hash })));
  const signatures = `0x${sigs.map((s) => s.slice(2)).join('')}` as Hex;
  const txHash = await wallet.writeContract({
    address: safe,
    abi: safeAbi,
    functionName: 'execTransaction',
    args: [tx.to, tx.value, tx.data, tx.operation, tx.safeTxGas, tx.baseGas, tx.gasPrice, tx.gasToken, tx.refundReceiver, signatures],
    gas: 2_000_000n,
  });
  const receipt = await pub.waitForTransactionReceipt({ hash: txHash });
  if (receipt.status !== 'success') throw new Error('execTransaction reverted');
  executed.push({ tx: txToJson(tx), executionTxHash: txHash });
  return txHash;
}

const nonce = () => pub.readContract({ address: safe, abi: safeAbi, functionName: 'nonce' });

/** Asks the co-signer about a transaction, as the service would. */
async function ask(tx: SafeTx, extra: { firstSeen?: any; history?: typeof executed } = {}) {
  await testClient.mine({ blocks: 2 }); // the action reads one block behind the head
  return runner.run(
    { chainId: 1, safe, guard },
    { tx: txToJson(tx), policy, history: extra.history ?? executed, firstSeen: extra.firstSeen, rpc },
  );
}

before(async () => {
  if (!ready) return;
  anvil = spawn('anvil', ['--chain-id', '1', '--port', String(PORT), '--silent'], { stdio: 'ignore' });
  for (let i = 0; i < 50; i++) {
    try {
      await pub.getBlockNumber();
      break;
    } catch {
      await new Promise((r) => setTimeout(r, 100));
    }
  }
  const singleton = await deploy('Safe.sol/Safe.json');
  const factory = await deploy('SafeProxyFactory.sol/SafeProxyFactory.json');
  guard = await deploy('CosignerGuard.sol/CosignerGuard.json');

  const initializer = encodeFunctionData({
    abi: safeAbi,
    functionName: 'setup',
    args: [owners.map((o) => o.address), 2n, zeroAddress, '0x', zeroAddress, zeroAddress, 0n, zeroAddress],
  });
  const created = await pub.waitForTransactionReceipt({
    hash: await wallet.writeContract({ address: factory, abi: factoryAbi, functionName: 'createProxyWithNonce', args: [singleton, initializer, 1n] }),
  });
  safe = parseEventLogs({ abi: factoryAbi, logs: created.logs })[0]!.args.proxy.toLowerCase() as Address;
  await testClient.setBalance({ address: safe, value: parseEther('500') });

  policy = {
    version: 1,
    chainId: 1,
    safe,
    native: { symbol: 'ETH', price: { kind: 'fixed', usd: 3000 } },
    tokens: [],
    allowlist: [{ address: VENDOR, label: 'Vendor', role: 'recipient' }],
    delegatecallTargets: [],
    rules: {
      newRecipientDelay: { hours: 24 },
      outflowLimit: { usd: 250_000, windowHours: 24 },
      blockUnknownDelegatecall: true,
      confirmAbove: null,
      authorityDelay: { hours: 48 },
      swapReturns: null,
    },
  };
});

after(() => {
  anvil?.kill();
});

test('monitor mode: a verdict, and no approval, before the guard names this key', { skip: !ready }, async () => {
  const r = await ask(safeTx({ to: VENDOR, value: parseEther('1') }, await nonce()));
  assert.equal(r.verdict.decision, 'sign');
  assert.equal(r.enforcing, false);
  assert.equal(r.approval, null);
  assert.match(r.verdictSignature, /^0x[0-9a-f]{130}$/);
});

test('enforce mode: only what the policy allows can leave the Safe', { skip: !ready }, async () => {
  // Onboard: the co-signer's address comes from the action itself.
  const { cosigner } = await ask(safeTx({ to: VENDOR }, await nonce()));
  await execute(
    safeTx({ to: guard, data: encodeFunctionData({ abi: guardAbi, functionName: 'setup', args: [cosigner, policyHash(policy), 7 * 86400] }) }, await nonce()),
  );
  await execute(safeTx({ to: safe, data: encodeFunctionData({ abi: safeAbi, functionName: 'setGuard', args: [guard] }) }, await nonce()));
  assert.equal(await pub.readContract({ address: guard, abi: guardAbi, functionName: 'enforcing', args: [safe] }), true);

  // 1. A payment the policy allows. Owners alone cannot execute it; with the approval they can.
  const payment = safeTx({ to: VENDOR, value: parseEther('10') }, await nonce());
  await assert.rejects(execute(payment), 'two owner signatures are no longer enough');
  const ok = await ask(payment);
  assert.equal(ok.verdict.decision, 'sign');
  assert.equal(ok.enforcing, true);
  assert.ok(ok.approval, 'an approval is issued');
  await wallet.writeContract({ address: guard, abi: guardAbi, functionName: 'approve', args: [safe, ok.safeTxHash, BigInt(ok.approval!.validUntil), ok.approval!.signature] });
  await execute(payment);
  assert.equal(await pub.getBalance({ address: VENDOR }), parseEther('10'));

  // 2. Over the limit: 10 ETH already left today, 80 more would make $270k.
  const tooMuch = safeTx({ to: VENDOR, value: parseEther('80') }, await nonce());
  const no = await ask(tooMuch);
  assert.equal(no.verdict.decision, 'refuse');
  assert.equal(no.approval, null);
  assert.ok(no.verdict.reasons.some((x) => x.rule === 'outflowLimit' && x.message.includes('$270,000')));
  await assert.rejects(execute(tooMuch));

  // 3. The service cannot hide today's spending from the enclave.
  const hidden = await ask(tooMuch, { history: executed.slice(0, -1) });
  assert.equal(hidden.verdict.decision, 'refuse');
  assert.ok(hidden.verdict.reasons.some((x) => x.rule === 'facts'));
  const small = safeTx({ to: VENDOR, value: parseEther('1') }, await nonce());
  assert.equal((await ask(small, { history: [] })).approval, null, 'no approval without confirmed history');

  // 4. A different policy than the one on-chain gets nothing signed.
  const loose = structuredClone(policy);
  loose.rules.outflowLimit = null;
  await testClient.mine({ blocks: 2 });
  const swapped = await runner.run({ chainId: 1, safe, guard }, { tx: txToJson(tooMuch), policy: loose, history: executed, rpc });
  assert.equal(swapped.approval, null);
  assert.ok(swapped.verdict.reasons.some((x) => x.rule === 'policy'));

  // 5. A new recipient is held; the hold is timed by the enclave's own receipt.
  const toStranger = safeTx({ to: STRANGER, value: parseEther('1') }, await nonce());
  // Single-provider dev mode must never mint a first-seen receipt.
  await testClient.mine({ blocks: 2 });
  const singleHeld = await runner.run(
    { chainId: 1, safe, guard },
    { tx: txToJson(toStranger), policy, history: executed, rpc: { alchemy: rpc.alchemy }, allowSingleProvider: true },
  );
  assert.equal(singleHeld.verdict.decision, 'hold');
  assert.equal(singleHeld.firstSeen, null);

  const held = await ask(toStranger);
  assert.equal(held.verdict.decision, 'hold');
  assert.ok(held.firstSeen);
  await testClient.increaseTime({ seconds: 23 * 3600 });
  assert.equal((await ask(toStranger, { firstSeen: held.firstSeen })).verdict.decision, 'hold');
  await assert.rejects(
    ask(toStranger, { firstSeen: { seenAt: held.firstSeen!.seenAt - 86400, signature: held.firstSeen!.signature } }),
    /receipt was not issued/,
    'a backdated receipt is rejected',
  );
  await testClient.increaseTime({ seconds: 2 * 3600 });
  // More than a day has passed, so the 10 ETH payment has left the window and its nonce with it.
  const released = await ask(toStranger, { firstSeen: held.firstSeen });
  assert.equal(released.verdict.decision, 'sign');
  await wallet.writeContract({ address: guard, abi: guardAbi, functionName: 'approve', args: [safe, released.safeTxHash, BigInt(released.approval!.validUntil), released.approval!.signature] });
  await execute(toStranger);
  assert.equal(await pub.getBalance({ address: STRANGER }), parseEther('1'));

  // 6. Removing the guard is an authority change: held, so not executable today.
  const remove = safeTx({ to: safe, data: encodeFunctionData({ abi: safeAbi, functionName: 'setGuard', args: [zeroAddress] }) }, await nonce());
  const r6 = await ask(remove);
  assert.equal(r6.verdict.decision, 'hold');
  assert.equal(r6.approval, null);
  await assert.rejects(execute(remove));

  // 7. An approval does not keep. Left unused for a day it lapses, and a fresh one is needed.
  const late = safeTx({ to: VENDOR, value: parseEther('1') }, await nonce());
  const first = await ask(late);
  const relay = (r: typeof first) =>
    wallet.writeContract({ address: guard, abi: guardAbi, functionName: 'approve', args: [safe, r.safeTxHash, BigInt(r.approval!.validUntil), r.approval!.signature] });
  await pub.waitForTransactionReceipt({ hash: await relay(first) });
  await testClient.increaseTime({ seconds: 25 * 3600 });
  await testClient.mine({ blocks: 1 });
  await assert.rejects(execute(late), 'the approval has lapsed');
  const again = await ask(late);
  assert.ok(again.approval!.validUntil > first.approval!.validUntil);
  await pub.waitForTransactionReceipt({ hash: await relay(again) });
  await execute(late);
});
