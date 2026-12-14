// Exercise both selectors on the original deployed bytecode. Never send to a public RPC.
import assert from 'node:assert/strict';
import { keccak256, stringToHex, zeroHash } from 'viem';
import { guardDomain } from '../../src/safe/hash.ts';
import { guardAbi, LEGACY_GUARD, Onchain } from '../../src/server/onchain.ts';
import { fork, owner, sent, wallet } from './base.mjs';

assert(fork);
const transportFetch = globalThis.fetch;
globalThis.fetch = (url, init) => {
  assert(
    ['https://base-mainnet.g.alchemy.com/v2/forktestkey', 'http://127.0.0.1:8567', 'http://127.0.0.1:8567/'].includes(
      String(url),
    ),
  );
  return transportFetch('http://127.0.0.1:8567', init);
};
try {
  // The old guard keys its config by msg.sender, so a fresh account suffices for the relay test.
  await sent(
    await wallet.writeContract({
      address: LEGACY_GUARD,
      abi: guardAbi,
      functionName: 'setup',
      args: [owner.address, zeroHash, 86400],
    }),
  );
  const view = new Onchain('forktestkey', process.env.BROWSER_TEST_KEY);
  const hash = keccak256(stringToHex('legacy approval fixture'));
  const signature = await owner.signTypedData({
    domain: guardDomain(8453, LEGACY_GUARD),
    primaryType: 'Approval',
    types: {
      Approval: [
        { name: 'safe', type: 'address' },
        { name: 'safeTxHash', type: 'bytes32' },
      ],
    },
    message: { safe: owner.address, safeTxHash: hash },
  });
  const relay = () => view.relayApproval(8453, LEGACY_GUARD, owner.address, hash, undefined, signature);
  assert.match(await relay(), /^0x[0-9a-f]{64}$/);
  assert.equal(await relay(), 'already');
  console.log('Legacy relay and retry passed');
} finally {
  globalThis.fetch = transportFetch;
}
