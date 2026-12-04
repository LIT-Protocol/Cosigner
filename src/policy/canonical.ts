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

const MAX_UINT256 = (1n << 256n) - 1n;

function checkAddress(v: unknown, name: string): Address {
  if (typeof v !== 'string' || !/^0x[0-9a-fA-F]{40}$/.test(v)) throw new Error(`${name} is not an address`);
  return v.toLowerCase() as Address;
}

function checkUint256(v: unknown, name: string): bigint {
  if (typeof v !== 'string' && typeof v !== 'number' && typeof v !== 'bigint') throw new Error(`${name} is not an integer`);
  const n = BigInt(v);
  if (n < 0n || n > MAX_UINT256) throw new Error(`${name} out of uint256 range`);
  return n;
}

function checkHex(v: unknown): Hex {
  const s = v === '' || v === null || v === undefined ? '0x' : v;
  if (typeof s !== 'string' || !/^0x([0-9a-fA-F]{2})*$/.test(s)) throw new Error('data is not valid hex');
  return s.toLowerCase() as Hex;
}

export function txFromJson(j: SafeTxJson): SafeTx {
  const op = Number(j.operation);
  if (op !== 0 && op !== 1) throw new Error('operation must be 0 or 1');
  return {
    to: checkAddress(j.to, 'to'),
    value: checkUint256(j.value, 'value'),
    data: checkHex(j.data),
    operation: op,
    safeTxGas: checkUint256(j.safeTxGas, 'safeTxGas'),
    baseGas: checkUint256(j.baseGas, 'baseGas'),
    gasPrice: checkUint256(j.gasPrice, 'gasPrice'),
    gasToken: checkAddress(j.gasToken, 'gasToken'),
    refundReceiver: checkAddress(j.refundReceiver, 'refundReceiver'),
    nonce: checkUint256(j.nonce, 'nonce'),
  };
}
