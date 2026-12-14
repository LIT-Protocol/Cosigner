import assert from 'node:assert/strict';
import { concat, encodeFunctionData, encodePacked, parseAbi, zeroAddress, parseEventLogs } from 'viem';
import { safeTxHash } from '../../src/safe/hash.ts';
import { abi, owner, rpc, sent, wallet } from './base.mjs';
import { guardAbi, safeAbi } from '../../src/server/onchain.ts';
import { gateAddress, STOCK_HANDLERS } from '../../src/server/gates.ts';
import { chain } from '../../src/chains.ts';
import { defaultPolicy } from '../../src/policy/defaults.ts';
import { policyHash } from '../../src/policy/canonical.ts';
export async function install(safe, file, state) {
  const guard = chain(8453).guard;
  const policy = defaultPolicy(8453, safe);
  policy.allowlist = [{ address: owner.address.toLowerCase(), label: 'Test owner', role: 'recipient' }];
  assert.equal(state.policyHash, policyHash(policy));
  assert.equal(state.runner, 'chipotle');
  const expected = [
    [safe, safeAbi, 'setFallbackHandler', [gateAddress(guard, STOCK_HANDLERS[2])]],
    [guard, guardAbi, 'setup', [state.cosigner, state.policyHash, 86400]],
    [safe, safeAbi, 'setGuard', [guard]],
  ];
  assert.equal(file.transactions.length, 3);
  const packed = expected.map(([to, abi, functionName, args], i) => {
    const data = encodeFunctionData({ abi, functionName, args });
    const t = file.transactions[i];
    assert.equal(t.to.toLowerCase(), to.toLowerCase());
    assert.equal(t.data, data);
    assert.equal(t.value, '0');
    return encodePacked(['uint8', 'address', 'uint256', 'uint256', 'bytes'], [0, to, 0n, BigInt((data.length - 2) / 2), data]);
  });
  const data = encodeFunctionData({
    abi: parseAbi(['function multiSend(bytes)']),
    functionName: 'multiSend',
    args: [concat(packed)],
  });
  const to = '0x9641d764fc13c8B624c04430C7356C1C7C8102e2';
  const hash = safeTxHash(8453, safe, {
    to,
    value: 0n,
    data,
    operation: 1,
    safeTxGas: 0n,
    baseGas: 0n,
    gasPrice: 0n,
    gasToken: zeroAddress,
    refundReceiver: zeroAddress,
    nonce: 0n,
  });
  const call = {
    address: safe,
    abi,
    functionName: 'execTransaction',
    args: [to, 0n, data, 1, 0n, 0n, 0n, zeroAddress, zeroAddress, await owner.sign({ hash })],
  };
  assert.equal((await rpc.simulateContract({ ...call, account: owner })).result, true);
  const receipt = await sent(await wallet.writeContract(call));
  assert.equal(parseEventLogs({ abi, eventName: 'ExecutionSuccess', logs: receipt.logs })[0].args.txHash, hash);
}
