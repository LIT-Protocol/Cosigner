import assert from 'node:assert/strict';
import { hashTypedData, decodeFunctionData, zeroAddress, hexToString, parseEventLogs } from 'viem';
import { safeTxHash } from '../../src/safe/hash.ts';
import { owner, rpc, wallet, sent, abi, service } from './base.mjs';

export function payment(safe, to, nonce) {
  const tx = {
    to,
    value: 500000000000n,
    data: '0x',
    operation: 0,
    safeTxGas: 0n,
    baseGas: 0n,
    gasPrice: 0n,
    gasToken: zeroAddress,
    refundReceiver: zeroAddress,
    nonce: BigInt(nonce),
  };
  const hash = safeTxHash(8453, safe, tx);
  let execute = false,
    executionHash;
  const request = async (method, params) => {
    if (method === 'eth_signTypedData_v4' || method === 'eth_signTypedData') {
      const typed = typeof params[1] === 'string' ? JSON.parse(params[1]) : params[1];
      assert.equal(hashTypedData(typed), hash);
      return owner.sign({ hash });
    }
    if (method === 'eth_sendTransaction' && execute) {
      const [outer] = params;
      assert.equal(outer.to.toLowerCase(), safe.toLowerCase());
      assert.equal(BigInt(outer.value ?? 0), 0n);
      const { functionName, args } = decodeFunctionData({ abi, data: outer.data });
      assert.equal(functionName, 'execTransaction');
      const [to, value, data, operation, safeTxGas, baseGas, gasPrice, gasToken, refundReceiver, signature] = args;
      assert.equal(
        safeTxHash(8453, safe, {
          to,
          value,
          data,
          operation,
          safeTxGas,
          baseGas,
          gasPrice,
          gasToken,
          refundReceiver,
          nonce: tx.nonce,
        }),
        hash,
      );
      assert.equal(signature.toLowerCase(), (await owner.sign({ hash })).toLowerCase());
      assert.equal(await rpc.readContract({ address: safe, abi, functionName: 'nonce' }), tx.nonce);
      const call = { address: safe, abi, functionName, args };
      assert.equal((await rpc.simulateContract({ ...call, account: owner })).result, true);
      execute = false;
      const receipt = await sent(await wallet.writeContract(call));
      assert.equal(parseEventLogs({ abi, eventName: 'ExecutionSuccess', logs: receipt.logs })[0].args.txHash, hash);
      executionHash = receipt.transactionHash;
      return executionHash;
    }
    throw Error('Unexpected wallet method ' + method);
  };
  return {
    request,
    hash,
    get executionHash() {
      return executionHash;
    },
    allowExecution: () => {
      execute = true;
    },
  };
}

// Keep the key in Node. The page can sign only the expected SIWE login and exact payment.
export async function inject(ctx, pay) {
  await ctx.exposeBinding('walletRequest', async ({ frame }, method, params) => {
    const origin = new URL(frame.url()).origin;
    if (frame !== frame.page().mainFrame() || ![service, 'https://app.safe.global'].includes(origin)) throw Error('wrong origin');
    if (['eth_accounts', 'eth_requestAccounts'].includes(method)) return [owner.address];
    if (method === 'eth_chainId') return '0x2105';
    if (method === 'net_version') return '8453';
    if (method === 'wallet_switchEthereumChain' && params[0].chainId === '0x2105') return null;
    if (method === 'personal_sign' && origin !== 'https://app.safe.global') {
      const message = params[0].startsWith('0x') ? hexToString(params[0]) : params[0];
      if (message.startsWith(new URL(origin).host + ' wants you to sign in') && message.includes('Sign in to Lit Cosigner.'))
        return owner.signMessage({ message });
    }
    if (
      /^eth_(call|getBalance|getCode|getBlockByNumber|gasPrice|estimateGas|getTransactionCount|getTransactionByHash|getTransactionReceipt|blockNumber|feeHistory|maxPriorityFeePerGas)$/.test(
        method,
      )
    )
      return rpc.request({ method, params });
    assert.equal(origin, 'https://app.safe.global');
    return pay.request(method, params);
  });
  await ctx.addInitScript((address) => {
    const w = {
      isMetaMask: true,
      selectedAddress: address,
      chainId: '0x2105',
      isConnected: () => true,
      on: () => w,
      removeListener: () => w,
      request: ({ method, params }) => window.walletRequest(method, params),
    };
    window.ethereum = w;
    const announce = () =>
      window.dispatchEvent(
        new CustomEvent('eip6963:announceProvider', {
          detail: {
            info: {
              uuid: '5cf7a437-19d4-4d86-ac5a-b9efab89a933',
              name: 'Test Wallet',
              rdns: 'org.test.wallet',
              icon: 'data:image/svg+xml,<svg xmlns="http://www.w3.org/2000/svg"/>',
            },
            provider: w,
          },
        }),
      );
    window.addEventListener('eip6963:requestProvider', announce);
    announce();
  }, owner.address);
}
