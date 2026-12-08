import { zeroAddress } from 'viem';
import type { Runner } from '../action/runner.js';
import type { RpcKeys } from '../facts/rpc.js';
import { txFromJson } from '../policy/canonical.js';
import { defaultPolicy } from '../policy/defaults.js';
import type { Address, SafeTxJson } from '../policy/types.js';
import { safeTxHash } from '../safe/hash.js';

export function safeRef(chainId: number, address: string) {
  return `${chainId}:${address.toLowerCase()}`;
}

export function configuredSafes(value = '') {
  const refs = value.split(',').map((s) => s.trim().toLowerCase()).filter(Boolean);
  if (refs.some((ref) => !/^[1-9]\d*:0x[0-9a-f]{40}$/.test(ref))) throw new Error('Expected chainId:0xAddress');
  return new Set(refs);
}

// Run only after the worker has read this Safe's on-chain state and transaction queue.
// A zero-value simulation under a guardless action cannot issue or relay an approval.
export class WatchHealth {
  private lastSuccess = 0;
  private lastAttempt = 0;

  constructor(private safe: string, private pollSeconds: number) {}

  status(now = Date.now()) {
    const ok = this.lastSuccess > 0 && now - this.lastSuccess < (900 + 3 * this.pollSeconds) * 1000;
    return { ok, lastVerdictAt: this.lastSuccess ? new Date(this.lastSuccess).toISOString() : null };
  }

  async afterPoll(chainId: number, address: Address, nonce: number, runner: Runner, rpc: RpcKeys) {
    if (safeRef(chainId, address) !== this.safe || runner.kind !== 'chipotle') return;
    const now = Date.now();
    if (now - this.lastAttempt < 900_000) return;
    this.lastAttempt = now;
    const to = '0x000000000000000000000000000000000000dead';
    const tx: SafeTxJson = { to, value: '0', data: '0x', operation: 0, safeTxGas: '0', baseGas: '0', gasPrice: '0',
      gasToken: zeroAddress, refundReceiver: zeroAddress, nonce: String(nonce) };
    const policy = defaultPolicy(chainId, address);
    policy.allowlist = [{ address: to, role: 'recipient', label: 'Watch check' }];
    policy.rules.outflowLimit = null;
    const result = await runner.run({ chainId, safe: address, guard: null }, { tx, policy, rpc });
    if (result.safeTxHash !== safeTxHash(chainId, address, txFromJson(tx)) || result.verdict.decision !== 'sign' || result.approval) {
      throw new Error(`Unexpected Watch check verdict: ${result.verdict.reasons.map((reason) => reason.message).join(' ')}`);
    }
    this.lastSuccess = Date.now();
  }
}
