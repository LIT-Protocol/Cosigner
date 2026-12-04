import assert from 'node:assert/strict';
import { test } from 'node:test';
import { decodeFunctionData } from 'viem';
import { gateAddress, signatureState, STOCK_HANDLERS } from '../src/server/gates.js';
import { safeAbi } from '../src/server/onchain.js';
import { builderChecksum, plan } from '../src/server/plans.js';

test('a Transaction Builder file carries the checksum Safe expects', () => {
  // This file and its checksum were accepted by Safe's Transaction Builder without its
  // "changed properties" warning.
  const file = {
    version: '1.0',
    chainId: '8453',
    createdAt: 1796277309866,
    meta: { name: 'Turn on Lit Cosigner', description: '', txBuilderVersion: '1.17.0', createdFromSafeAddress: '0x86919D69D4f7f847630713498a36998e9A5a6F59' },
    transactions: [
      { to: '0xCD693Eb5E7d3A6303b3CabBBFe191B26081B5B84', value: '0', data: '0x23dc6d9a', contractMethod: null, contractInputsValues: null },
    ],
  };
  const sum = builderChecksum(file);
  assert.match(sum, /^0x[0-9a-f]{64}$/);
  // The name is left out of the checksum, as Safe does; everything else is covered.
  assert.equal(builderChecksum({ ...file, meta: { ...file.meta, name: 'Renamed' } }), sum);
  assert.notEqual(builderChecksum({ ...file, chainId: '1' }), sum);
  assert.notEqual(builderChecksum({ ...file, transactions: [{ ...file.transactions[0]!, data: '0x9bc58fb3' }] }), sum);
});

test('turning enforcement on also stops the Safe signing messages off-chain', () => {
  const guard = '0x72f6b6b2388be86137012d7e51b97294bda87490' as const;
  const safe = (fallbackHandler: string | null) =>
    ({ chain_id: 1, address: '0x86919d69d4f7f847630713498a36998e9a5a6f59', cosigner: guard, policy_hash: `0x${'11'.repeat(32)}`, info: { fallbackHandler } }) as any;
  const handlerSet = (step: { data: `0x${string}` }) => decodeFunctionData({ abi: safeAbi, data: step.data }).args![0];

  for (const stock of STOCK_HANDLERS) {
    const gate = gateAddress(guard, stock);
    assert.deepEqual(signatureState(guard, stock), { kind: 'open', gate });
    assert.deepEqual(signatureState(guard, gate), { kind: 'blocked', restore: stock });
    // Safe's service reports addresses with a checksum.
    const on = plan('enable', safe(stock.toUpperCase().replace('0X', '0x')), guard).steps;
    assert.equal(on.length, 3);
    assert.equal(String(handlerSet(on[0]!)).toLowerCase(), gate);
    // Leaving puts the stock handler back.
    const off = plan('remove', safe(gate), guard).steps;
    assert.equal(off.length, 2);
    assert.equal(String(handlerSet(off[1]!)).toLowerCase(), stock);
  }
  // A Safe with no handler cannot sign anyway, and one we do not know is left alone.
  for (const other of [null, `0x${'00'.repeat(20)}`, '0x3efcbb83a4a7afcb4f68d501e2c2203a38be77f4']) {
    assert.equal(plan('enable', safe(other), guard).steps.length, 2);
    assert.equal(plan('remove', safe(other), guard).steps.length, 1);
  }
  assert.equal(signatureState(guard, null).kind, 'none');
  assert.equal(signatureState(guard, '0x3efcbb83a4a7afcb4f68d501e2c2203a38be77f4').kind, 'unknown');
});
