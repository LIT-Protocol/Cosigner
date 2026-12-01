import { keccak256, stringToBytes } from 'viem';
import type { Address, Hex, Policy, SafeTx, SafeTxJson } from './types.js';

/** JSON with object keys sorted, so equal values always encode to the same bytes. */
export function canonicalJson(value: unknown): string {
  if (value === null || typeof value !== 'object') {
    if (typeof value === 'number' && !Number.isFinite(value)) throw new Error('non-finite number');
    if (typeof value === 'bigint' || value === undefined) throw new Error('not JSON');
    return JSON.stringify(value);
  }
  if (Array.isArray(value)) return `[${value.map(canonicalJson).join(',')}]`;
  const obj = value as Record<string, unknown>;
  const keys = Object.keys(obj)
    .filter((k) => obj[k] !== undefined)
    .sort();
  return `{${keys.map((k) => `${JSON.stringify(k)}:${canonicalJson(obj[k])}`).join(',')}}`;
}

/** The hash the guard stores on-chain for a Safe's policy. */
export function policyHash(policy: Policy): Hex {
  return keccak256(stringToBytes(canonicalJson(policy)));
}

export function txToJson(tx: SafeTx): SafeTxJson {
  return {
    ...tx,
    value: tx.value.toString(),
    safeTxGas: tx.safeTxGas.toString(),
    baseGas: tx.baseGas.toString(),
    gasPrice: tx.gasPrice.toString(),
    nonce: tx.nonce.toString(),
  };
}

export function txFromJson(j: SafeTxJson): SafeTx {
  const op = Number(j.operation);
  if (op !== 0 && op !== 1) throw new Error('operation must be 0 or 1');
  return {
    to: j.to.toLowerCase() as Address,
    value: BigInt(j.value),
    data: (j.data || '0x') as Hex,
    operation: op,
    safeTxGas: BigInt(j.safeTxGas),
    baseGas: BigInt(j.baseGas),
    gasPrice: BigInt(j.gasPrice),
    gasToken: j.gasToken.toLowerCase() as Address,
    refundReceiver: j.refundReceiver.toLowerCase() as Address,
    nonce: BigInt(j.nonce),
  };
}
