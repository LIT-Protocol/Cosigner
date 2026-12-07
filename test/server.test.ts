import assert from 'node:assert/strict';
import type { IncomingMessage } from 'node:http';
import { test } from 'node:test';
import { encodeAbiParameters, encodeFunctionData, pad, parseAbi, parseEther, toHex, zeroAddress } from 'viem';
import { collectFacts } from '../src/facts/collect.js';
import { decodeEffects } from '../src/policy/decode.js';
import { defaultPolicy } from '../src/policy/defaults.js';
import type { Address, Hex, SafeTx } from '../src/policy/types.js';
import { safeTxHash } from '../src/safe/hash.js';
import { Auth } from '../src/server/auth.js';
import { clientIp } from '../src/server/limit.js';
import { notify } from '../src/server/notify.js';
import { plan } from '../src/server/plans.js';
import type { SafeRow } from '../src/server/worker.js';

const SAFE = '0x8f2a00000000000000000000000000000000c410' as Address;
const GUARD = '0xcd693eb5e7d3a6303b3cabbbfe191b26081b5b84' as Address;
const COSIGNER = '0x1111111111111111111111111111111111111111' as Address;
const OLD_COSIGNER = '0x2222222222222222222222222222222222222222' as Address;
const STRANGER = '0x4c10000000000000000000000000000000000090' as Address;
const TRANSFER_TOPIC = '0xddf252ad1be2c89b69c2b068fc378daa952ba7f163c4a11628f55a4df523b3ef';
const EXECUTION_SUCCESS_TOPIC = '0x442e715f626346e8c54381002da614f62bee8d27386535b2521ec8540898556e';

const fakeReq = (headers: Record<string, string | undefined>, remoteAddress = '10.0.0.1'): IncomingMessage =>
  ({ headers, socket: { remoteAddress } }) as unknown as IncomingMessage;

test('Auth.sameOrigin requires matching Origin or Referer', () => {
  const auth = new Auth({} as any, 'secret-admin-token', new URL('https://cosigner.litprotocol.com'));
  assert.equal(auth.sameOrigin(fakeReq({ origin: 'https://cosigner.litprotocol.com' })), true);
  assert.equal(auth.sameOrigin(fakeReq({ origin: 'https://evil.example' })), false);
  assert.equal(auth.sameOrigin(fakeReq({ origin: 'null' })), false);
  assert.equal(auth.sameOrigin(fakeReq({ referer: 'https://cosigner.litprotocol.com/app' })), true);
  assert.equal(auth.sameOrigin(fakeReq({ referer: 'https://evil.example/page' })), false);
  assert.equal(auth.sameOrigin(fakeReq({})), false);
});

test('Auth.who requires Bearer prefix for admin token', async () => {
  const auth = new Auth({} as any, 'super-secret-token', new URL('https://cosigner.litprotocol.com'));
  assert.deepEqual(await auth.who(fakeReq({ authorization: 'Bearer super-secret-token' })), { kind: 'admin' });
  assert.equal(await auth.who(fakeReq({ authorization: 'super-secret-token' })), null);
  assert.equal(await auth.who(fakeReq({ authorization: 'Bearer wrong' })), null);
});

test('clientIp prefers rightmost X-Forwarded-For over spoofable X-Real-IP', () => {
  assert.equal(
    clientIp(fakeReq({ 'x-real-ip': 'spoofed-1', 'x-forwarded-for': '1.2.3.4, 203.0.113.5' })),
    '203.0.113.5',
  );
  assert.equal(clientIp(fakeReq({ 'x-real-ip': '198.51.100.2' })), '198.51.100.2');
  assert.equal(clientIp(fakeReq({}, '127.0.0.1')), '127.0.0.1');
});

test('plan(enable) uses setup on a fresh or exited Safe and updates config on an actively configured Safe', () => {
  const baseSafe: SafeRow = {
    id: 1,
    chain_id: 8453,
    address: SAFE,
    label: 'Treasury',
    policy: defaultPolicy(8453, SAFE),
    policy_hash: `0x${'aa'.repeat(32)}` as Hex,
    pending_policy: null,
    pending_policy_hash: null,
    cosigner: COSIGNER,
    guard: GUARD,
    template_sha: '0'.repeat(64),
    owners: [STRANGER],
    guard_state: null,
    nonce: 0,
    webhook_url: null,
    created_by: STRANGER,
    info: null,
  };

  const fresh = plan('enable', baseSafe, GUARD, 7);
  assert.equal(fresh.steps.length, 2);
  assert.equal(fresh.steps[0]!.data.slice(0, 10), '0x8bca14db'); // setup

  const exited: SafeRow = {
    ...baseSafe,
    guard_state: {
      installed: zeroAddress,
      cosigner: OLD_COSIGNER,
      policyHash: `0x${'bb'.repeat(32)}` as Hex,
      exitDelay: 7 * 86400,
      disableAt: 1_700_000_000,
    },
  };
  const reenable = plan('enable', exited, GUARD, 14);
  assert.deepEqual(
    reenable.steps.map((s) => s.data.slice(0, 10)),
    ['0x8bca14db', '0xe19a9dd9'], // setup (honors new 14-day exitDelay), setGuard
  );

  const stillExiting: SafeRow = {
    ...baseSafe,
    guard_state: {
      installed: zeroAddress,
      cosigner: OLD_COSIGNER,
      policyHash: `0x${'bb'.repeat(32)}` as Hex,
      exitDelay: 7 * 86400,
      disableAt: Math.floor(Date.now() / 1000) + 86400,
    },
  };
  const resume = plan('enable', stillExiting, GUARD, 7);
  assert.deepEqual(
    resume.steps.map((s) => s.data.slice(0, 10)),
    ['0x02045138', '0x97238b75', '0x9bc58fb3', '0xe19a9dd9'], // setCosigner, setPolicyHash, cancelDisable, setGuard
  );

  const remove = plan('remove', exited, GUARD);
  assert.deepEqual(
    remove.steps.map((s) => s.data.slice(0, 10)),
    ['0xe19a9dd9', '0x2f2770db'], // setGuard(0), guard.disable()
  );
});

test('collectFacts rejects spoofed zero-value and non-Safe-executed priorPayments and nets swap history', async () => {
  const policy = defaultPolicy(1, SAFE);
  policy.native.price = { kind: 'fixed', usd: 3000 };
  policy.tokens = policy.tokens.map((t) => ({ ...t, price: { kind: 'fixed', usd: t.symbol === 'WETH' ? 3000 : 1 } }));
  // Only a call to a contract the policy lists as a swap is set against what came back.
  policy.allowlist = [{ address: '0x1111111254eeb25477b68fb85ed929f73a960582', label: '1inch', role: 'swap' }];
  const usdc = policy.tokens[0]!.address.toLowerCase() as Address;
  const weth = policy.tokens[2]!.address.toLowerCase() as Address;

  const currentTx: SafeTx = {
    to: usdc,
    value: 0n,
    data: encodeFunctionData({
      abi: parseAbi(['function transfer(address to, uint256 amount)']),
      functionName: 'transfer',
      args: [STRANGER, 1000_000_000n],
    }),
    operation: 0,
    safeTxGas: 0n,
    baseGas: 0n,
    gasPrice: 0n,
    gasToken: zeroAddress,
    refundReceiver: zeroAddress,
    nonce: 2n,
  };
  const swapHistoryTx: SafeTx = {
    ...currentTx,
    to: '0x1111111254eeb25477b68fb85ed929f73a960582' as Address,
    data: '0x12345678',
    nonce: 1n,
  };
  const swapHash = safeTxHash(1, SAFE, swapHistoryTx);

  const spoofZeroHash = `0x${'11'.repeat(32)}` as Hex;
  const spoofNoExecHash = `0x${'22'.repeat(32)}` as Hex;
  const swapExecHash = `0x${'33'.repeat(32)}` as Hex;
  const realPayHash = `0x${'44'.repeat(32)}` as Hex;
  const validRecipient = '0x9999999999999999999999999999999999999999' as Address;

  const simReturn = encodeAbiParameters(
    [{ type: 'bool' }, { type: 'bytes' }, { type: 'int256[]' }],
    [true, '0x', [0n, -1000_000_000n, 0n, 0n]],
  );

  const receipts: Record<string, any> = {
    // Attacker called transferFrom(safe, STRANGER, 0) without Safe execution.
    [spoofZeroHash]: {
      status: '0x1',
      blockNumber: toHex(95n),
      logs: [
        { address: usdc, topics: [TRANSFER_TOPIC.toUpperCase(), pad(SAFE), pad(STRANGER)], data: pad('0x0') },
      ],
    },
    // Non-zero transferFrom pulled externally (no Safe ExecutionSuccess log).
    [spoofNoExecHash]: {
      status: '0x1',
      blockNumber: toHex(96n),
      logs: [
        { address: usdc, topics: [TRANSFER_TOPIC, pad(SAFE), pad(STRANGER)], data: pad(toHex(100n)) },
      ],
    },
    // Fair historical swap: 300,000 USDC out, 100 WETH ($300,000) in -> nothing lost.
    [swapExecHash]: {
      status: '0x1',
      blockNumber: toHex(97n),
      logs: [
        { address: SAFE, topics: [EXECUTION_SUCCESS_TOPIC, swapHash], data: '0x' },
        { address: usdc, topics: [TRANSFER_TOPIC, pad(SAFE), pad('0x1111111254eeb25477b68fb85ed929f73a960582')], data: pad(toHex(300_000_000_000n)) },
        { address: weth, topics: [TRANSFER_TOPIC, pad('0x1111111254eeb25477b68fb85ed929f73a960582'), pad(SAFE)], data: pad(toHex(parseEther('100'))) },
      ],
    },
    // Legitimate non-zero ERC-20 payment executed by the Safe.
    [realPayHash]: {
      status: '0x1',
      blockNumber: toHex(50n),
      logs: [
        { address: SAFE, topics: [EXECUTION_SUCCESS_TOPIC, `0x${'ab'.repeat(32)}`], data: '0x' },
        { address: usdc, topics: [TRANSFER_TOPIC, pad(SAFE), pad(validRecipient)], data: pad(toHex(5_000_000n)) },
      ],
    },
  };

  const mockFetch = async (_url: string, init: any) => {
    const reqs = JSON.parse(init.body);
    const replies = reqs.map((q: any) => {
      let result: any = '0x';
      if (q.method === 'eth_blockNumber') result = toHex(100n);
      else if (q.method === 'eth_getBlockByNumber') result = { hash: `0x${'aa'.repeat(32)}`, timestamp: toHex(1_800_000_000n) };
      else if (q.method === 'eth_getStorageAt') result = '0x0'; // short RPC zero slot
      else if (q.method === 'eth_getTransactionReceipt') result = receipts[q.params[0].toLowerCase()] ?? null;
      else if (q.method === 'eth_call') {
        const [{ to, data }, blockTag] = q.params;
        if (data === '0xaffed0e0') result = pad(toHex(blockTag === toHex(99n) ? 2n : 1n));
        else if (to.toLowerCase() === '0x00000000000000000000000000000000c0516ee5') result = simReturn;
      }
      return { jsonrpc: '2.0', id: q.id, result };
    });
    return { ok: true, json: async () => replies };
  };

  const effects = [
    ...decodeEffects(currentTx, { safe: SAFE, guard: null }),
    { kind: 'erc20Transfer' as const, token: usdc, to: validRecipient, amount: 1n },
  ];
  const collected = await collectFacts({
    chainId: 1,
    safe: SAFE,
    guard: null,
    policy,
    tx: currentTx,
    effects,
    history: [{ tx: swapHistoryTx, executionTxHash: swapExecHash }],
    priorPayments: [
      { recipient: STRANGER, txHash: spoofZeroHash },
      { recipient: STRANGER, txHash: spoofNoExecHash },
      { recipient: validRecipient, txHash: realPayHash },
    ],
    providers: [
      { name: 'p1', url: 'https://p1.invalid' },
      { name: 'p2', url: 'https://p2.invalid' },
    ],
    fetchFn: mockFetch,
  });

  assert.deepEqual(collected.problems, []);
  assert.equal(collected.guard.installed, zeroAddress);
  assert.equal(collected.facts.outflowUsdInWindow, 30_000, 'a fair historical swap counts only for the 10% it put at risk');
  assert.deepEqual(collected.facts.knownRecipients, [validRecipient], 'spoofed zero-value and non-Safe transfers are rejected');
});

test('notify disables Discord mentions and reports delivery failures', async () => {
  const realFetch = globalThis.fetch;
  let capturedBody: any = null;
  try {
    globalThis.fetch = (async (_url: any, init: any) => {
      capturedBody = JSON.parse(init.body);
      return new Response(null, { status: 204 });
    }) as typeof fetch;
    const ok = await notify('https://discord.com/api/webhooks/123456/abcdef', 'Hello @everyone');
    assert.equal(ok, true);
    assert.deepEqual(capturedBody.allowed_mentions, { parse: [] });

    globalThis.fetch = (async () => new Response('not found', { status: 404 })) as typeof fetch;
    const failed = await notify('https://discord.com/api/webhooks/123456/abcdef', 'Hello');
    assert.equal(failed, false);
  } finally {
    globalThis.fetch = realFetch;
  }
});
