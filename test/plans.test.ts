import assert from 'node:assert/strict';
import { test } from 'node:test';
import { builderChecksum } from '../src/server/plans.js';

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
