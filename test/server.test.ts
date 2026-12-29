import assert from 'node:assert/strict';
import type { IncomingMessage } from 'node:http';
import { test } from 'node:test';
import { encodeAbiParameters, encodeFunctionData, pad, parseAbi, parseEther, toHex, zeroAddress } from 'viem';
import { collectFacts } from '../src/facts/collect.js';
import { decodeEffects } from '../src/policy/decode.js';
import { defaultPolicy } from '../src/policy/defaults.js';
import type { Address, Hex, SafeTx } from '../src/policy/types.js';
import { SafeService } from '../src/safe/sts.js';
import { safeTxHash } from '../src/safe/hash.js';
import { Auth } from '../src/server/auth.js';
import { signatureState } from '../src/server/gates.js';
import { clientIp } from '../src/server/limit.js';
import { notify } from '../src/server/notify.js';
import { LEGACY_GUARD, slotAddr } from '../src/server/onchain.js';
import { plan } from '../src/server/plans.js';
import { scanSafe } from '../src/server/scan.js';
import { Worker, type SafeRow } from '../src/server/worker.js';

const SAFE = '0x8f2a00000000000000000000000000000000c410' as Address;
const GUARD = '0x77327b3d2d5e8dc059f103c2f87bba277af563c6' as Address;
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

  // If the user picks a different exit delay while the guard is configured but uninstalled,
  // disable() + setup() resets the guard cleanly so the chosen exit delay takes effect.
  const resumeNewDelay = plan('enable', stillExiting, GUARD, 14);
  assert.deepEqual(
    resumeNewDelay.steps.map((s) => s.data.slice(0, 10)),
    ['0x2f2770db', '0x8bca14db', '0xe19a9dd9'], // disable, setup (14d), setGuard
  );

  // The original deployment has no disable() method. Including it reverts the whole batch.
  const legacy: SafeRow = { ...exited, guard: LEGACY_GUARD };
  assert.deepEqual(plan('remove', legacy, LEGACY_GUARD).steps.map(x => x.to), [SAFE]);
  assert.throws(() => plan('enable', legacy, LEGACY_GUARD), /re-enrol/);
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

test('slotAddr normalizes short, empty, and uppercase storage words', () => {
  assert.equal(slotAddr(undefined), zeroAddress);
  assert.equal(slotAddr('0x' as Hex), zeroAddress);
  assert.equal(slotAddr('0x0' as Hex), zeroAddress);
  assert.equal(signatureState(GUARD, slotAddr('0x0' as Hex)).kind, 'none');
  assert.equal(slotAddr('0x1234' as Hex), '0x0000000000000000000000000000000000001234');
  assert.equal(
    slotAddr('0x000000000000000000000000F48F2B2D2A534E402487B3EE7C18C33AEC0FE5E4' as Hex),
    '0xf48f2b2d2a534e402487b3ee7c18c33aec0fe5e4',
  );
  assert.equal(
    signatureState(GUARD, slotAddr('0x000000000000000000000000F48F2B2D2A534E402487B3EE7C18C33AEC0FE5E4' as Hex)).kind,
    'open',
  );
});

test('scanSafe marks cosigner active only when the guard is actually enforcing on-chain', async () => {
  const mockClient = (enforcing: boolean) =>
    ({
      readContract: async ({ functionName }: { functionName: string }) => {
        if (functionName === 'getOwners') return [STRANGER];
        if (functionName === 'getThreshold') return 1n;
        if (functionName === 'nonce') return 3n;
        if (functionName === 'VERSION') return '1.4.1';
        if (functionName === 'getModulesPaginated') return [[], '0x0000000000000000000000000000000000000001'];
        if (functionName === 'enforcing') return enforcing;
        if (functionName === 'balanceOf') return 0n;
        if (functionName === 'latestRoundData') return [0n, 3000_00000000n, 0n, 0n, 0n];
        throw new Error(`unexpected ${functionName}`);
      },
      getStorageAt: async ({ slot }: { slot: string }) =>
        slot === '0x4a204f620c8c5ccdca3fd54d003badd85ba500436a431f0cbda4f558c93c34c8' ? pad(GUARD) : '0x0',
      getBalance: async () => 0n,
    }) as any;

  const inert = await scanSafe(mockClient(false), 1, SAFE, GUARD, async () => []);
  assert.equal(inert!.setup.guard, GUARD);
  assert.equal(inert!.setup.cosigner, false);

  const active = await scanSafe(mockClient(true), 1, SAFE, GUARD, async () => []);
  assert.equal(active!.setup.guard, GUARD);
  assert.equal(active!.setup.cosigner, true);
});

test('Worker skips relaying expired approvals and invalidates queued approvals on generation bump', async () => {
  const policy = defaultPolicy(1, SAFE);
  const txJson = {
    to: STRANGER,
    value: '0',
    data: '0x' as Hex,
    operation: 0 as const,
    safeTxGas: '0',
    baseGas: '0',
    gasPrice: '0',
    gasToken: zeroAddress,
    refundReceiver: zeroAddress,
    nonce: '0',
  };
  const hash = safeTxHash(1, SAFE, {
    to: STRANGER,
    value: 0n,
    data: '0x',
    operation: 0,
    safeTxGas: 0n,
    baseGas: 0n,
    gasPrice: 0n,
    gasToken: zeroAddress,
    refundReceiver: zeroAddress,
    nonce: 0n,
  });

  const txRow: any = {
    id: 1,
    safe_tx_hash: hash,
    nonce: 0,
    tx: txJson,
    confirmations: 0,
    decision: 'sign',
    result: { approval: { validUntil: Math.floor(Date.now() / 1000) - 60, signature: `0x${'11'.repeat(65)}` } },
    first_seen: null,
    policy_hash: `0x${'aa'.repeat(32)}`,
    evaluated_at: new Date(),
    eval_error: null,
    approval_tx: null,
    approval_error: null,
    notified: null,
    created_at: new Date(),
  };

  let relayed = 0;
  let invalidated = 0;
  let evaluated = 0;
  const queries: string[] = [];
  const fakeDb = {
    query: async (sql: string) => {
      queries.push(sql);
      if (sql.includes("result - 'approval'")) {
        invalidated++;
        txRow.evaluated_at = null;
        txRow.approval_tx = null;
        txRow.approval_error = null;
        delete txRow.result.approval;
        return { rows: [], rowCount: 1 };
      }
      if (sql.includes("from transactions where safe_id = $1 and status = 'queued' order by nonce")) {
        return { rows: [txRow], rowCount: 1 };
      }
      if (sql.includes("and decision = 'sign' and approval_tx is null")) {
        return { rows: txRow.decision === 'sign' && !txRow.approval_tx ? [txRow] : [], rowCount: 1 };
      }
      return { rows: [], rowCount: 0 };
    },
  } as any;
  const fakeSts = {
    pending: async () => [{ safeTxHash: hash, tx: txJson, confirmations: [], submissionDate: new Date().toISOString() }],
    executedSince: async () => [],
    recentExecuted: async () => [],
    priorPayment: async () => null,
  } as any;
  const fakeRunner = {
    kind: 'local',
    run: async () => {
      evaluated++;
      const freshUntil = Math.floor(Date.now() / 1000) + 3600;
      txRow.result = { safeTxHash: hash, verdict: { decision: 'sign', reasons: [], holdUntil: null, outflowUsd: 0 }, approval: { validUntil: freshUntil, signature: `0x${'22'.repeat(65)}` } };
      txRow.evaluated_at = new Date();
      return txRow.result;
    },
  } as any;
  let onchainGen = 1;
  const fakeChain = {
    relayerAddress: COSIGNER,
    safeState: async () => ({
      nonce: 0,
      owners: [STRANGER, COSIGNER],
      threshold: 2,
      version: '1.4.1',
      modules: [],
      fallbackHandler: zeroAddress,
      guard: { installed: GUARD, cosigner: COSIGNER, policyHash: `0x${'aa'.repeat(32)}` as Hex, exitDelay: 86400, disableAt: 0, generation: onchainGen },
    }),
    windowStartNonce: async () => 0,
    relayApproval: async () => {
      relayed++;
      return `0x${'ab'.repeat(32)}` as Hex;
    },
  } as any;

  const safeRow: SafeRow = {
    id: 1,
    chain_id: 1,
    address: SAFE,
    label: 'Treasury',
    policy,
    policy_hash: `0x${'aa'.repeat(32)}` as Hex,
    pending_policy: null,
    pending_policy_hash: null,
    cosigner: COSIGNER,
    guard: GUARD,
    template_sha: '0'.repeat(64),
    owners: [STRANGER, COSIGNER],
    guard_state: { installed: GUARD, cosigner: COSIGNER, policyHash: `0x${'aa'.repeat(32)}` as Hex, exitDelay: 86400, disableAt: 0, generation: 1 },
    nonce: 0,
    webhook_url: null,
    created_by: STRANGER,
    info: null,
  };

  const worker = new Worker(fakeDb, fakeSts, fakeRunner, fakeChain, { rpc: {}, recheckSeconds: 900, publicOrigin: 'https://cosigner.litprotocol.com' });
  // Poll 1: approval is expired and confirmations (0) < threshold - 1 (1), so neither re-evaluated nor relayed.
  await worker.pollSafe(safeRow);
  assert.equal(evaluated, 0);
  assert.equal(relayed, 0);

  // Poll 2: generation bumped on-chain -> cached approval is invalidated, re-evaluated, and fresh signature relayed.
  onchainGen = 2;
  await worker.pollSafe(safeRow);
  assert.equal(invalidated, 1);
  assert.equal(evaluated, 1);
  assert.equal(relayed, 1);
});

test('scan marks missing data unknown, keeps verified balances and avoids unsupported findings', async () => {
  const unavailable = async () => { throw new Error('RPC timeout'); };
  const client = {
    async readContract({ functionName }: { functionName: string }) {
      if (functionName === 'getOwners') return [STRANGER];
      if (functionName === 'getThreshold') return 1n;
      if (functionName === 'nonce') return 0n;
      if (functionName === 'VERSION') return '1.4.1';
      return unavailable();
    },
    getStorageAt: unavailable,
    getBalance: async () => 2n * 10n ** 18n,
  } as any;
  const report = await scanSafe(client, 1, SAFE, GUARD, unavailable);
  assert.ok(report);
  assert.equal(report.setup.modules, null);
  assert.equal(report.setup.guard, undefined);
  assert.equal(report.setup.cosigner, null);
  assert.equal(report.funds.usd, null);
  assert.deepEqual(report.funds.items, [{ symbol: 'ETH', amount: '2', usd: null }]);
  assert.deepEqual(report.findings, []);
  for (const name of ['enabled modules', 'transaction guard', 'USDT balance', 'ETH price', 'transaction history']) {
    assert.ok(report.unavailable.includes(name), name);
  }
});

test('Safe quota warnings escalate once per window and exhausted requests wait for reset', async () => {
  const realFetch = globalThis.fetch;
  const service = new SafeService(undefined);
  const warnings: number[] = [];
  service.onQuotaWarning = (q) => warnings.push(q.remaining);
  let remaining = 21;
  globalThis.fetch = async () => Response.json({}, {
    status: remaining ? 200 : 429,
    headers: { 'x-ratelimit-limit': '100', 'x-ratelimit-remaining': String(remaining), 'x-ratelimit-reset': '3600' },
  });
  try {
    for (remaining of [21, 20, 19, 5, 4]) await service.info(1, SAFE);
    remaining = 0;
    await assert.rejects(service.info(1, SAFE), /429/);
    await assert.rejects(service.info(1, SAFE), /exhausted/);
    assert.equal(service.requests, 6);
    assert.deepEqual(warnings, [20, 5, 0]);
    service.quota!.resetsAt = Date.now() - 1;
    remaining = 20;
    await service.info(1, SAFE);
    assert.deepEqual(warnings, [20, 5, 0, 20]);
  } finally {
    globalThis.fetch = realFetch;
  }
});
