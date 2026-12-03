import assert from 'node:assert/strict';
import { test } from 'node:test';
import { encodeFunctionData, encodePacked, parseAbi, parseEther } from 'viem';
import { canonicalJson, policyHash, txFromJson, txToJson } from '../src/policy/canonical.js';
import { decodeEffects, MULTISEND_CALL_ONLY } from '../src/policy/decode.js';
import { defaultPolicy } from '../src/policy/defaults.js';
import { evaluate } from '../src/policy/evaluate.js';
import type { Address, Facts, Hex, Policy, SafeTx } from '../src/policy/types.js';
import { safeTxHash } from '../src/safe/hash.js';

const SAFE = '0x8f2a00000000000000000000000000000000c410' as Address;
const GUARD = '0x6a4d000000000000000000000000000000000001' as Address;
const DEEL = '0x7a30000000000000000000000000000000000e21' as Address;
const STRANGER = '0x4c10000000000000000000000000000000000090' as Address;
const ROUTER = '0x1111111254eeb25477b68fb85ed929f73a960582' as Address;
const ZERO = '0x0000000000000000000000000000000000000000' as Address;
const policy: Policy = (() => {
  const p = defaultPolicy(1, SAFE);
  p.rules.confirmAbove = { usd: 100_000, confirmations: 2 };
  p.allowlist = [
    { address: DEEL, label: 'Deel', role: 'recipient' },
    { address: ROUTER, label: '1inch', role: 'swap' },
  ];
  return p;
})();
const USDC = policy.tokens[0]!.address;
const WETH = policy.tokens[2]!.address.toLowerCase();

const erc20 = parseAbi([
  'function transfer(address to, uint256 amount)',
  'function approve(address spender, uint256 amount)',
  'function increaseAllowance(address spender, uint256 amount)',
]);
const safeAbi = parseAbi([
  'function addOwnerWithThreshold(address owner, uint256 threshold)',
  'function setGuard(address guard)',
]);
const guardAbi = parseAbi(['function scheduleDisable()', 'function setPolicyHash(bytes32 h)']);
const usdc = (n: number) => BigInt(n) * 1_000_000n;

function tx(over: Partial<SafeTx>): SafeTx {
  return {
    to: DEEL,
    value: 0n,
    data: '0x',
    operation: 0,
    safeTxGas: 0n,
    baseGas: 0n,
    gasPrice: 0n,
    gasToken: ZERO,
    refundReceiver: ZERO,
    nonce: 7n,
    ...over,
  };
}
const pay = (to: Address, amount: number) =>
  tx({ to: USDC, data: encodeFunctionData({ abi: erc20, functionName: 'transfer', args: [to, usdc(amount)] }) });

function facts(over: Partial<Facts> = {}): Facts {
  return {
    now: 1_800_000_000,
    nonce: 7n,
    prices: { native: 3000, [USDC.toLowerCase()]: 1, [policy.tokens[1]!.address.toLowerCase()]: 1, [WETH]: 3000 },
    knownRecipients: [],
    outflowUsdInWindow: 0,
    sim: { ok: true, deltas: {} },
    firstSeenAt: null,
    confirmations: 0,
    ...over,
  };
}
const run = (t: SafeTx, f: Partial<Facts> = {}, p: Policy = policy) =>
  evaluate(p, t, decodeEffects(t, { safe: SAFE, guard: GUARD }), facts(f));
const rules = (v: ReturnType<typeof run>, level: string) => v.reasons.filter((r) => r.level === level).map((r) => r.rule);

// ---------------------------------------------------------------- the six scenarios from the prototype

test('allowance methods retain their spender and amount with trailing calldata', () => {
  for (const functionName of ['approve', 'increaseAllowance'] as const) {
    const data = encodeFunctionData({ abi: erc20, functionName, args: [DEEL, 1n] });
    const effects = decodeEffects(tx({ to: USDC, data: `${data}00` }), { safe: SAFE });
    assert.deepEqual(effects, [{ kind: 'erc20Approve', token: USDC.toLowerCase(), spender: DEEL, amount: 1n }]);
  }
});

test('payroll to a listed vendor is signed', () => {
  const v = run(pay(DEEL, 42_000));
  assert.equal(v.decision, 'sign');
  assert.equal(Math.round(v.outflowUsd), 42_000);
});

test('a DELEGATECALL to an unknown contract is refused (the Bybit pattern)', () => {
  const v = run(tx({ to: STRANGER, operation: 1, data: '0xa9059cbb' + '00'.repeat(64) as Hex }));
  assert.equal(v.decision, 'refuse');
  assert.deepEqual(rules(v, 'refuse'), ['delegatecall']);
});

test('with that rule off, the same DELEGATECALL gets through with a warning', () => {
  const p = structuredClone(policy);
  p.rules.blockUnknownDelegatecall = false;
  const v = run(tx({ to: STRANGER, operation: 1, data: '0xa9059cbb' + '00'.repeat(64) as Hex }), {}, p);
  assert.equal(v.decision, 'sign');
  assert.deepEqual(rules(v, 'warn'), ['delegatecall']);
});

test('a large payment to a new address is held twice over', () => {
  const v = run(pay(STRANGER, 190_000));
  assert.equal(v.decision, 'hold');
  assert.deepEqual(rules(v, 'hold').sort(), ['confirmAbove', 'newRecipientDelay']);
  assert.equal(v.holdUntil, 1_800_000_000 + 24 * 3600);
});

test('a new-recipient hold clears 24 hours after first sight, not before', () => {
  const seen = 1_800_000_000 - 24 * 3600;
  assert.equal(run(pay(STRANGER, 500), { firstSeenAt: seen + 1 }).decision, 'hold');
  assert.equal(run(pay(STRANGER, 500), { firstSeenAt: seen }).decision, 'sign');
});

test('an address the Safe has paid before is not new', () => {
  assert.equal(run(pay(STRANGER, 500), { knownRecipients: [STRANGER] }).decision, 'sign');
});

test('adding an owner and lowering the threshold waits 48 hours', () => {
  const t = tx({
    to: SAFE,
    data: encodeFunctionData({ abi: safeAbi, functionName: 'addOwnerWithThreshold', args: [STRANGER, 2n] }),
  });
  const v = run(t);
  assert.equal(v.decision, 'hold');
  assert.deepEqual(rules(v, 'hold'), ['authorityDelay']);
  assert.equal(run(t, { firstSeenAt: 1_800_000_000 - 48 * 3600 }).decision, 'sign');
});

test('a swap whose proceeds go elsewhere is refused', () => {
  const swap = tx({ to: ROUTER, data: '0x12aa3caf' + '00'.repeat(64) as Hex });
  const leak = run(swap, { sim: { ok: true, deltas: { [USDC.toLowerCase()]: (-usdc(250_000)).toString() } } });
  assert.equal(leak.decision, 'refuse');
  assert.ok(rules(leak, 'refuse').includes('swapReturns'));

  const good = run(swap, {
    sim: {
      ok: true,
      deltas: { [USDC.toLowerCase()]: (-usdc(90_000)).toString(), [WETH]: parseEther('29.8').toString() },
    },
  });
  assert.equal(good.decision, 'sign');
  assert.ok(good.outflowUsd < 1000, 'a fair swap is not counted as outflow');
});

test('swap accounting includes other approvals alongside the simulated loss', () => {
  const swap = tx({ to: ROUTER, data: '0x12345678' });
  const effects = decodeEffects(swap, { safe: SAFE });
  const f = facts({ sim: { ok: true, deltas: { native: (-parseEther('1')).toString() } } });
  for (const [spender, expected] of [[DEEL, 253_000], [STRANGER, 253_000], [ROUTER, 3_000]] as const) {
    const v = evaluate(policy, swap, [...effects, { kind: 'erc20Approve', token: USDC, spender, amount: usdc(250_000) }], f);
    assert.equal(v.outflowUsd, expected);
    assert.equal(rules(v, 'refuse').includes('outflowLimit'), spender !== ROUTER);
    assert.equal(rules(v, 'hold').includes('confirmAbove'), spender !== ROUTER);
  }
});

test('the fourth vendor payment of the day trips the 24-hour limit', () => {
  const v = run(pay(DEEL, 60_000), { outflowUsdInWindow: 210_000 });
  assert.equal(v.decision, 'refuse');
  assert.deepEqual(rules(v, 'refuse'), ['outflowLimit']);
  assert.equal(run(pay(DEEL, 40_000), { outflowUsdInWindow: 210_000 }).decision, 'sign');
});

// ---------------------------------------------------------------- things an attacker would try

test('confirmations clear the large-payment hold', () => {
  assert.equal(run(pay(DEEL, 150_000)).decision, 'hold');
  assert.equal(run(pay(DEEL, 150_000), { confirmations: 2 }).decision, 'sign');
});

test('only the transaction at the front of the queue is ever signed', () => {
  assert.equal(run(tx({ nonce: 8n })).decision, 'hold');
  assert.equal(run(tx({ nonce: 6n })).decision, 'refuse');
});

test('a gas refund is refused, since it pays out of the Safe', () => {
  assert.deepEqual(rules(run({ ...pay(DEEL, 10), gasPrice: 1n }), 'refuse'), ['gasRefund']);
});

test('payments hidden in a MultiSend batch are all counted', () => {
  const inner = [pay(DEEL, 200_000), pay(DEEL, 100_000)];
  const packed = encodePacked(
    inner.flatMap(() => ['uint8', 'address', 'uint256', 'uint256', 'bytes'] as const),
    inner.flatMap((t) => [0, t.to, t.value, BigInt((t.data.length - 2) / 2), t.data] as const) as any,
  );
  const batch = tx({
    to: MULTISEND_CALL_ONLY[0] as Address,
    operation: 1,
    data: encodeFunctionData({ abi: parseAbi(['function multiSend(bytes txs)']), functionName: 'multiSend', args: [packed] }),
  });
  const v = run(batch);
  assert.equal(Math.round(v.outflowUsd), 300_000);
  assert.ok(rules(v, 'refuse').includes('outflowLimit'));
});

test('a DELEGATECALL inside a MultiSend batch is still a DELEGATECALL', () => {
  const packed = encodePacked(['uint8', 'address', 'uint256', 'uint256', 'bytes'], [1, STRANGER, 0n, 4n, '0xdeadbeef']);
  const batch = tx({
    to: MULTISEND_CALL_ONLY[0] as Address,
    operation: 1,
    data: encodeFunctionData({ abi: parseAbi(['function multiSend(bytes txs)']), functionName: 'multiSend', args: [packed] }),
  });
  assert.deepEqual(rules(run(batch), 'refuse'), ['delegatecall']);
});

test('a malformed MultiSend payload is treated as an opaque DELEGATECALL', () => {
  const batch = tx({ to: MULTISEND_CALL_ONLY[0] as Address, operation: 1, data: '0x8d80ff0a00ff' });
  const effects = decodeEffects(batch, { safe: SAFE, guard: GUARD });
  assert.equal(effects[0]!.kind, 'delegatecall');
});

test('an unlimited approval to an unknown spender is refused', () => {
  const t = tx({ to: USDC, data: encodeFunctionData({ abi: erc20, functionName: 'approve', args: [STRANGER, 2n ** 256n - 1n] }) });
  assert.ok(rules(run(t), 'refuse').includes('outflowLimit'));
});

test('a token the policy cannot price is refused, not waved through', () => {
  const t = tx({ to: STRANGER, data: encodeFunctionData({ abi: erc20, functionName: 'transfer', args: [DEEL, 5n] }) });
  assert.ok(rules(run(t), 'refuse').includes('outflowLimit'));
});

test('value the simulation sees leaving counts even when the call data hides it', () => {
  const opaque = tx({ to: DEEL, data: '0xdeadbeef' });
  const v = run(opaque, { sim: { ok: true, deltas: { native: (-parseEther('100')).toString() } } });
  assert.equal(Math.round(v.outflowUsd), 300_000);
  assert.equal(v.decision, 'refuse');
});

test('a transaction that would revert is refused', () => {
  assert.ok(rules(run(pay(DEEL, 10), { sim: { ok: false, deltas: {} } }), 'refuse').includes('simulation'));
});

test('removing the guard is an authority change; starting the exit is not delayed', () => {
  const remove = tx({ to: SAFE, data: encodeFunctionData({ abi: safeAbi, functionName: 'setGuard', args: [ZERO] }) });
  assert.equal(run(remove).decision, 'hold');
  const policyChange = tx({
    to: GUARD,
    data: encodeFunctionData({ abi: guardAbi, functionName: 'setPolicyHash', args: [`0x${'11'.repeat(32)}`] }),
  });
  assert.equal(run(policyChange).decision, 'hold');
  const exit = tx({ to: GUARD, data: encodeFunctionData({ abi: guardAbi, functionName: 'scheduleDisable' }) });
  assert.equal(run(exit).decision, 'sign');
});

test('a Safe cancelling its own queued transaction is signed', () => {
  assert.equal(run(tx({ to: SAFE })).decision, 'sign');
});

// ---------------------------------------------------------------- hashing

test('policy hash ignores key order and changes with any value', () => {
  const a = policyHash(policy);
  const shuffled = JSON.parse(JSON.stringify(policy, Object.keys(policy).reverse() as any)) as Policy;
  assert.equal(policyHash({ ...shuffled, rules: policy.rules, tokens: policy.tokens, allowlist: policy.allowlist, native: policy.native, delegatecallTargets: [] }), a);
  const b = structuredClone(policy);
  b.rules.outflowLimit!.usd += 1;
  assert.notEqual(policyHash(b), a);
  assert.equal(canonicalJson({ b: 1, a: [2, { d: 3, c: 4 }] }), '{"a":[2,{"c":4,"d":3}],"b":1}');
});

test('a transaction survives the trip through JSON, and its hash is stable', () => {
  const t = pay(DEEL, 42_000);
  assert.deepEqual(txFromJson(txToJson(t)), t);
  assert.equal(safeTxHash(1, SAFE, t), safeTxHash(1, SAFE, txFromJson(txToJson(t))));
  assert.notEqual(safeTxHash(1, SAFE, t), safeTxHash(8453, SAFE, t));
  assert.notEqual(safeTxHash(1, SAFE, t), safeTxHash(1, SAFE, { ...t, nonce: 8n }));
});
