// Exercise both selectors on the original deployed bytecode. Never send to a public RPC.
import assert from 'node:assert/strict';
import { encodeFunctionData, zeroAddress, zeroHash } from 'viem';
import { guardDomain, safeTxHash } from '../../src/safe/hash.ts';
import { safeAbi, guardAbi, LEGACY_GUARD, Onchain } from '../../src/server/onchain.ts';
import { createSafe, abi, rpc, fork, owner, sent, wallet } from './base.mjs';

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
  // Same Safe version and guard combination as the original production report.
  const safe = await createSafe(true);
  const view = new Onchain('forktestkey', process.env.BROWSER_TEST_KEY);
  const prepare = async (nonce, to, data, value = 0n) => {
    const tx = {
      to,
      value,
      data,
      nonce,
      operation: 0,
      safeTxGas: 0n,
      baseGas: 0n,
      gasPrice: 0n,
      gasToken: zeroAddress,
      refundReceiver: zeroAddress,
    };
    const hash = safeTxHash(8453, safe, tx);
    const call = {
      address: safe,
      abi,
      functionName: 'execTransaction',
      args: [to, value, data, 0, 0n, 0n, 0n, zeroAddress, zeroAddress, await owner.sign({ hash })],
    };
    return {
      hash,
      simulate: () => rpc.simulateContract({ ...call, account: owner }),
      execute: async () => sent(await wallet.writeContract(call)),
    };
  };
  await (
    await prepare(
      0n,
      LEGACY_GUARD,
      encodeFunctionData({ abi: guardAbi, functionName: 'setup', args: [owner.address, zeroHash, 86400] }),
    )
  ).execute();
  await (await prepare(1n, safe, encodeFunctionData({ abi: safeAbi, functionName: 'setGuard', args: [LEGACY_GUARD] }))).execute();
  const pay = await prepare(2n, owner.address, '0x', 1n);
  await assert.rejects(pay.simulate(), /revert/);
  const { hash } = pay;
  const signature = await owner.signTypedData({
    domain: guardDomain(8453, LEGACY_GUARD),
    primaryType: 'Approval',
    types: {
      Approval: [
        { name: 'safe', type: 'address' },
        { name: 'safeTxHash', type: 'bytes32' },
      ],
    },
    message: { safe, safeTxHash: hash },
  });
  const relay = () => view.relayApproval(8453, LEGACY_GUARD, safe, hash, undefined, signature);
  assert.match(await relay(), /^0x[0-9a-f]{64}$/);
  assert.equal(await relay(), 'already');
  assert.equal((await pay.simulate()).result, true);
  await pay.execute();
  assert.equal(await rpc.readContract({ address: safe, abi, functionName: 'nonce' }), 3n);
  console.log('Safe 1.5.0 legacy relay, retry and execution passed');
} finally {
  globalThis.fetch = transportFetch;
}
