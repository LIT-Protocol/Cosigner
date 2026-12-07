import { hashTypedData } from 'viem';
import type { Address, Hex, SafeTx } from '../policy/types.js';

const SAFE_TX_TYPES = {
  SafeTx: [
    { name: 'to', type: 'address' },
    { name: 'value', type: 'uint256' },
    { name: 'data', type: 'bytes' },
    { name: 'operation', type: 'uint8' },
    { name: 'safeTxGas', type: 'uint256' },
    { name: 'baseGas', type: 'uint256' },
    { name: 'gasPrice', type: 'uint256' },
    { name: 'gasToken', type: 'address' },
    { name: 'refundReceiver', type: 'address' },
    { name: 'nonce', type: 'uint256' },
  ],
} as const;

/** The hash owners sign, for Safe 1.3.0 and later. */
export function safeTxHash(chainId: number, safe: Address, tx: SafeTx): Hex {
  return hashTypedData({
    domain: { chainId, verifyingContract: safe },
    types: SAFE_TX_TYPES,
    primaryType: 'SafeTx',
    message: tx,
  });
}

export const APPROVAL_TYPES = {
  Approval: [
    { name: 'safe', type: 'address' },
    { name: 'safeTxHash', type: 'bytes32' },
    { name: 'validUntil', type: 'uint64' },
    { name: 'generation', type: 'uint64' },
  ],
} as const;

export function guardDomain(chainId: number, guard: Address) {
  return { name: 'LitCosignerGuard', version: '1', chainId, verifyingContract: guard } as const;
}

/** A separate domain for statements that are not approvals, so they can never be used as one. */
export function receiptDomain(chainId: number, safe: Address) {
  return { name: 'LitCosignerReceipt', version: '1', chainId, verifyingContract: safe } as const;
}

export const FIRST_SEEN_TYPES = {
  FirstSeen: [
    { name: 'safeTxHash', type: 'bytes32' },
    { name: 'seenAt', type: 'uint64' },
  ],
} as const;

export const VERDICT_TYPES = {
  Verdict: [
    { name: 'safeTxHash', type: 'bytes32' },
    { name: 'decision', type: 'string' },
    { name: 'policyHash', type: 'bytes32' },
    { name: 'blockNumber', type: 'uint64' },
    { name: 'enforcing', type: 'bool' },
  ],
} as const;
