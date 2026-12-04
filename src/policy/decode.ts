import type { Address, Effect, Hex, SafeTx } from './types.js';

/** MultiSendCallOnly 1.3.0 (both deployments) and 1.4.1. Inner calls cannot be DELEGATECALLs. */
export const MULTISEND_CALL_ONLY: readonly string[] = [
  '0x40a2accbd92bca938b02010e17a5b8929b49130d',
  '0xa1dabef33b3b82c7814b6d82a79e50f4ac44102b',
  '0x9641d764fc13c8b624c04430c7356c1c7c8102e2',
];

/** Canonical Uniswap Permit2 deployment on Ethereum, Base and Arbitrum. */
const PERMIT2 = '0x000000000022d473030f116ddee9f6b43ac78ba3';
const UINT160_MASK = (1n << 160n) - 1n;

const SEL = {
  multiSend: '0x8d80ff0a',
  transfer: '0xa9059cbb',
  approve: '0x095ea7b3',
  increaseAllowance: '0x39509351',
  transferFrom: '0x23b872dd',
  permit2Approve: '0x87517c45',
} as const;

/** Calls a Safe makes to itself to change who controls it. */
const SAFE_ADMIN: Record<string, string> = {
  '0x0d582f13': 'addOwnerWithThreshold',
  '0xf8dc5dd9': 'removeOwner',
  '0xe318b52b': 'swapOwner',
  '0x694e80c3': 'changeThreshold',
  '0x610b5925': 'enableModule',
  '0xe009cfde': 'disableModule',
  '0xe19a9dd9': 'setGuard',
  '0xf08a0323': 'setFallbackHandler',
  '0xe068df37': 'setModuleGuard',
  '0xb63e800d': 'setup',
};

/** Calls to the CosignerGuard that change the co-signer arrangement. */
const GUARD_ADMIN: Record<string, string> = {
  '0x8bca14db': 'guard.setup',
  '0x02045138': 'guard.setCosigner',
  '0x97238b75': 'guard.setPolicyHash',
  '0x23dc6d9a': 'guard.scheduleDisable',
  '0x9bc58fb3': 'guard.cancelDisable',
};

const lc = (a: string) => a.toLowerCase();
const word = (data: string, i: number) => data.slice(10 + i * 64, 10 + (i + 1) * 64);
const wordAddr = (data: string, i: number) => `0x${word(data, i).slice(24)}` as Address;
const wordUint = (data: string, i: number) => BigInt(`0x${word(data, i)}`);
const byteLen = (data: string) => (data.length - 2) / 2;

interface Call {
  to: Address;
  value: bigint;
  data: Hex;
  operation: number;
}

export interface DecodeContext {
  safe: Address;
  guard?: Address | null;
}

/**
 * Lists what a Safe transaction would do, from its call data alone. Anything not recognised is
 * reported as an opaque `call` or `delegatecall`, never dropped.
 */
export function decodeEffects(tx: Pick<SafeTx, 'to' | 'value' | 'data' | 'operation'>, ctx: DecodeContext): Effect[] {
  const out: Effect[] = [];
  walk(tx, ctx, out, 0);
  return out;
}

function walk(call: Call, ctx: DecodeContext, out: Effect[], depth: number) {
  const data = (call.data || '0x').toLowerCase() as Hex;
  const selector = data.slice(0, 10) as Hex;
  const to = lc(call.to) as Address;

  if (call.operation === 1) {
    if (MULTISEND_CALL_ONLY.includes(to) && selector === SEL.multiSend && depth < 4) {
      const inner = parseMultiSend(data);
      if (inner) {
        for (const c of inner) walk(c, ctx, out, depth + 1);
        return;
      }
    }
    out.push({ kind: 'delegatecall', to, selector: byteLen(data) >= 4 ? selector : '0x' });
    return;
  }
  if (call.operation !== 0) {
    out.push({ kind: 'delegatecall', to, selector: '0x' });
    return;
  }

  if (to === lc(ctx.safe)) {
    if (byteLen(data) === 0) {
      // A Safe paying itself with no data is the standard way to cancel a queued transaction.
      return;
    }
    out.push({ kind: 'authority', action: SAFE_ADMIN[selector] ?? `safe.unknown(${selector})`, target: to });
    return;
  }

  if (ctx.guard && to === lc(ctx.guard)) {
    const action = GUARD_ADMIN[selector] ?? `guard.unknown(${selector})`;
    // Starting the exit and cancelling it are never delayed: the first is the owners' right, and
    // the second only ever restores protection. Both take no arguments and carry no value.
    const exempt =
      (action === 'guard.scheduleDisable' || action === 'guard.cancelDisable') &&
      byteLen(data) === 4 &&
      call.value === 0n;
    out.push({ kind: 'authority', action, target: to, exempt });
    if (call.value > 0n) out.push({ kind: 'nativeTransfer', to, amount: call.value });
    return;
  }

  if (call.value > 0n) out.push({ kind: 'nativeTransfer', to, amount: call.value });
  if (byteLen(data) === 0) return;

  const len = byteLen(data);
  if (selector === SEL.transfer && len >= 68) {
    out.push({ kind: 'erc20Transfer', token: to, to: wordAddr(data, 0), amount: wordUint(data, 1) });
  } else if ((selector === SEL.approve || selector === SEL.increaseAllowance) && len >= 68) {
    out.push({ kind: 'erc20Approve', token: to, spender: wordAddr(data, 0), amount: wordUint(data, 1) });
  } else if (selector === SEL.transferFrom && len >= 100 && wordAddr(data, 0) === lc(ctx.safe)) {
    out.push({ kind: 'erc20Transfer', token: to, to: wordAddr(data, 1), amount: wordUint(data, 2) });
  } else if (to === PERMIT2 && selector === SEL.permit2Approve && len >= 132) {
    out.push({ kind: 'erc20Approve', token: wordAddr(data, 0), spender: wordAddr(data, 1), amount: wordUint(data, 2) & UINT160_MASK });
  } else {
    out.push({ kind: 'call', to, selector: len >= 4 ? selector : '0x', value: call.value });
  }
}

/** Parses `multiSend(bytes)`. Returns null if the payload is malformed in any way. */
export function parseMultiSend(data: Hex): Call[] | null {
  try {
    if (!/^0x([0-9a-f]{2})*$/.test(data) || data.length < 10) return null;
    const body = data.slice(10);
    const bodyBytes = BigInt(body.length / 2);
    if (bodyBytes < 64n) return null;
    const offset = BigInt(`0x${body.slice(0, 64)}`);
    if (offset < 32n || offset + 32n > bodyBytes) return null;
    const lenStart = Number(offset) * 2;
    const length = BigInt(`0x${body.slice(lenStart, lenStart + 64)}`);
    if (offset + 32n + length > bodyBytes) return null;
    const packedStart = lenStart + 64;
    const packedLen = Number(length) * 2;
    const packed = body.slice(packedStart, packedStart + packedLen);
    if (packed.length !== packedLen) return null;
    const calls: Call[] = [];
    let i = 0;
    while (i < packed.length) {
      if (i + 170 > packed.length) return null;
      const operation = parseInt(packed.slice(i, i + 2), 16);
      const to = `0x${packed.slice(i + 2, i + 42)}` as Address;
      const value = BigInt(`0x${packed.slice(i + 42, i + 106)}`);
      const dataLenBig = BigInt(`0x${packed.slice(i + 106, i + 170)}`);
      const remainingBytes = BigInt((packed.length - (i + 170)) / 2);
      if (dataLenBig > remainingBytes) return null;
      const end = i + 170 + Number(dataLenBig) * 2;
      calls.push({ operation, to, value, data: `0x${packed.slice(i + 170, end)}` });
      i = end;
    }
    return calls.length ? calls : null;
  } catch {
    return null;
  }
}
