// The facts the co-signer reads from the chain, against a scripted RPC: what counts as money
// already spent in the window, and what counts as proof that an address has been paid before.
import assert from 'node:assert/strict';
import { test } from 'node:test';
import { encodeAbiParameters, encodeFunctionData, pad, parseAbi, parseEther, toHex } from 'viem';
import { collectFacts, type ExecutedTx, type PriorPayment } from '../src/facts/collect.js';
import { decodeEffects } from '../src/policy/decode.js';
import { defaultPolicy } from '../src/policy/defaults.js';
import type { Address, Hex, Policy, SafeTx } from '../src/policy/types.js';
import { safeTxHash } from '../src/safe/hash.js';

const SAFE = '0x8f2a00000000000000000000000000000000c410' as Address;
const DEEL = '0x7a30000000000000000000000000000000000e21' as Address;
const STRANGER = '0x4c10000000000000000000000000000000000090' as Address;
const ROUTER = '0x1111111254eeb25477b68fb85ed929f73a960582' as Address;
const ZERO = '0x0000000000000000000000000000000000000000' as Address;
const NOW = 1_800_000_000;
const HEAD = 1000n;

const policy: Policy = (() => {
  const p = defaultPolicy(1, SAFE);
  p.native.price = { kind: 'fixed', usd: 3000 };
  p.tokens[2]!.price = { kind: 'fixed', usd: 3000 };
  p.allowlist = [
    { address: DEEL, label: 'Deel', role: 'recipient' },
    { address: ROUTER, label: '1inch', role: 'swap' },
  ];
  return p;
})();
const USDC = policy.tokens[0]!.address.toLowerCase() as Address;
const WETH = policy.tokens[2]!.address.toLowerCase() as Address;

const erc20 = parseAbi([
  'function transfer(address to, uint256 amount)',
  'function approve(address spender, uint256 amount)',
]);
const usdc = (n: number) => BigInt(n) * 1_000_000n;
const tx = (over: Partial<SafeTx>): SafeTx => ({
  to: DEEL,
  value: 0n,
  data: '0x',
  operation: 0,
  safeTxGas: 0n,
  baseGas: 0n,
  gasPrice: 0n,
  gasToken: ZERO,
  refundReceiver: ZERO,
  nonce: 0n,
  ...over,
});

type Log = { address: string; topics: string[]; data: string };
const TRANSFER = '0xddf252ad1be2c89b69c2b068fc378daa952ba7f163c4a11628f55a4df523b3ef';
const moved = (token: Address, from: Address, to: Address, amount: bigint): Log => ({
  address: token,
  topics: [TRANSFER, pad(from), pad(to)],
  data: pad(toHex(amount)),
});
const received = (from: Address, wei: bigint): Log => ({
  address: SAFE,
  topics: ['0x3d0ce9bfc3ed7d6862dbb28b2dea94561fe714a1b4d019aa8af39730d1ad7c3d', pad(from)],
  data: pad(toHex(wei)),
});
const executed = (t: SafeTx): Log => ({
  address: SAFE,
  topics: ['0x442e715f626346e8c54381002da614f62bee8d27386535b2521ec8540898556e', safeTxHash(1, SAFE, t)],
  data: pad('0x0'),
});

/** Runs collectFacts for a Safe whose whole history is `done`, each with the logs its execution left. */
async function collect(done: { tx: SafeTx; logs: Log[] }[], extra: { receipts?: Record<string, Log[]>; prior?: PriorPayment[]; judged?: SafeTx } = {}) {
  const receipts: Record<string, Log[]> = { ...extra.receipts };
  const history: ExecutedTx[] = done.map((d, i) => {
    const t = { ...d.tx, nonce: BigInt(i) };
    const hash = pad(toHex(i + 1)) as Hex;
    receipts[hash] = [...d.logs, executed(t)];
    return { tx: t, executionTxHash: hash };
  });
  const judged = { ...(extra.judged ?? tx({})), nonce: BigInt(done.length) };
  const answer = (c: { method: string; params: any[] }): unknown => {
    switch (c.method) {
      case 'eth_blockNumber':
        return toHex(HEAD);
      case 'eth_getBlockByNumber':
        return { hash: pad('0x1'), timestamp: toHex(NOW) };
      case 'eth_getStorageAt':
        return pad('0x0');
      case 'eth_getTransactionReceipt': {
        const logs = receipts[c.params[0]];
        return logs ? { status: '0x1', blockNumber: '0x10', logs } : null;
      }
      case 'eth_call':
        if (c.params[0].to === SAFE) return pad(toHex(c.params[1] === '0x0' ? 0 : done.length));
        return encodeAbiParameters(
          [{ type: 'bool' }, { type: 'bytes' }, { type: 'int256[]' }],
          [true, '0x', [0n, ...policy.tokens.map(() => 0n)]],
        );
    }
    throw new Error(`unscripted ${c.method}`);
  };
  return collectFacts({
    chainId: 1,
    safe: SAFE,
    guard: null,
    policy,
    tx: judged,
    effects: decodeEffects(judged, { safe: SAFE }),
    history,
    priorPayments: extra.prior ?? [],
    providers: [
      { name: 'a', url: 'a' },
      { name: 'b', url: 'b' },
    ],
    fetchFn: async (_url, init) => ({
      ok: true,
      json: async () => JSON.parse(init.body).map((c: any) => ({ jsonrpc: '2.0', id: c.id, result: answer(c) })),
    }),
  });
}
const windowUsd = async (...done: { tx: SafeTx; logs: Log[] }[]) => {
  const c = await collect(done);
  assert.deepEqual(c.problems, []);
  return Math.round(c.facts.outflowUsdInWindow);
};

const pay = (to: Address, n: number) => ({
  tx: tx({ to: USDC, data: encodeFunctionData({ abi: erc20, functionName: 'transfer', args: [to, usdc(n)] }) }),
  logs: [moved(USDC, SAFE, to, usdc(n))],
});
const approve = (spender: Address, n: bigint, logs: Log[] = []) => ({
  tx: tx({ to: USDC, data: encodeFunctionData({ abi: erc20, functionName: 'approve', args: [spender, n] }) }),
  logs,
});

test('payments made earlier in the window count for what they moved', async () => {
  assert.equal(await windowUsd(pay(DEEL, 50_000), { tx: tx({ to: STRANGER, value: parseEther('2') }), logs: [] }), 56_000);
});

test('an allowance granted earlier in the window still counts against the limit', async () => {
  assert.equal(await windowUsd(approve(STRANGER, usdc(200_000))), 200_000);
  assert.equal(await windowUsd(approve(STRANGER, usdc(200_000)), approve(STRANGER, usdc(40_000))), 240_000);
  // Not when the spender is a listed contract, and not when the allowance was taken away.
  assert.equal(await windowUsd(approve(ROUTER, usdc(200_000)), approve(STRANGER, 0n)), 0);
  // An address listed only to be paid collects an allowance like any other payment.
  assert.equal(await windowUsd(approve(DEEL, usdc(200_000))), 200_000);
  // It stacks on what the transaction moved: the allowance can still be drawn on afterwards.
  assert.equal(await windowUsd(approve(STRANGER, usdc(200_000), [moved(USDC, SAFE, STRANGER, usdc(50_000))])), 250_000);
});

test('a swap earlier in the window counts for what it put at risk, not what passed through it', async () => {
  const swap = tx({ to: ROUTER, data: '0x12aa3caf' });
  const tokenSwap = { tx: swap, logs: [moved(USDC, SAFE, ROUTER, usdc(300_000)), moved(WETH, ROUTER, SAFE, parseEther('99.5'))] };
  // 10% of what went in, the share the policy lets a swap lose, though it lost only $1,500.
  assert.equal(await windowUsd(tokenSwap), 30_000);
  const fromNative = { tx: tx({ to: ROUTER, value: parseEther('100'), data: '0x12aa3caf' }), logs: [moved(USDC, ROUTER, SAFE, usdc(299_000))] };
  assert.equal(await windowUsd(fromNative), 30_000);
  const toNative = { tx: swap, logs: [moved(USDC, SAFE, ROUTER, usdc(300_000)), received(ROUTER, parseEther('99'))] };
  assert.equal(await windowUsd(toNative), 30_000);
  // A loss beyond that share counts in full.
  const poor = { tx: swap, logs: [moved(USDC, SAFE, ROUTER, usdc(300_000)), moved(WETH, ROUTER, SAFE, parseEther('80'))] };
  assert.equal(await windowUsd(poor), 60_000);
  // Proceeds that went elsewhere are a loss in full.
  assert.equal(await windowUsd({ tx: swap, logs: [moved(USDC, SAFE, ROUTER, usdc(300_000))] }), 300_000);
  // Something that only looks like value arriving does not offset it.
  const fake = { address: STRANGER, topics: [TRANSFER, pad(ROUTER), pad(SAFE)], data: pad(toHex(usdc(300_000))) };
  assert.equal(await windowUsd({ tx: swap, logs: [moved(USDC, SAFE, ROUTER, usdc(300_000)), fake] }), 300_000);
});

test('only a real payment, in a transaction the Safe executed, makes an address known', async () => {
  const judged = pay(STRANGER, 10).tx;
  const known = async (logs: Log[], withExecution: boolean) => {
    const hash = pad('0xaa') as Hex;
    const c = await collect(withExecution ? [{ tx: tx({ to: ROUTER, data: '0x12aa3caf' }), logs }] : [], {
      judged,
      receipts: withExecution ? {} : { [hash]: logs },
      prior: [{ recipient: STRANGER, txHash: withExecution ? (pad(toHex(1)) as Hex) : hash }],
    });
    return c.facts.knownRecipients.includes(STRANGER);
  };
  assert.equal(await known([moved(USDC, SAFE, STRANGER, usdc(10))], true), true);
  // Anyone can call transferFrom(safe, anyone, 0) on a token. It proves nothing.
  assert.equal(await known([moved(USDC, SAFE, STRANGER, 0n)], false), false);
  assert.equal(await known([moved(USDC, SAFE, STRANGER, 0n)], true), false);
  // Nor does a spender moving the Safe's tokens in a transaction of its own.
  assert.equal(await known([moved(USDC, SAFE, STRANGER, usdc(10))], false), false);
});
