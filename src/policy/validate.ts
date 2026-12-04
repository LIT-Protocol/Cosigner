import type { Address, AllowlistEntry, Policy, Price } from './types.js';

class PolicyError extends Error {}
const fail = (msg: string): never => {
  throw new PolicyError(`invalid policy: ${msg}`);
};

function address(v: unknown, what: string): Address {
  if (typeof v !== 'string' || !/^0x[0-9a-fA-F]{40}$/.test(v)) fail(`${what} is not an address`);
  return (v as string).toLowerCase() as Address;
}
function num(v: unknown, what: string, min: number, max: number): number {
  if (typeof v !== 'number' || !Number.isFinite(v) || v < min || v > max) fail(`${what} must be between ${min} and ${max}`);
  return v as number;
}
function int(v: unknown, what: string, min: number, max: number): number {
  const n = num(v, what, min, max);
  if (!Number.isInteger(n)) fail(`${what} must be a whole number`);
  return n;
}
function text(v: unknown, what: string, max: number): string {
  if (typeof v !== 'string' || v.length === 0 || v.length > max) fail(`${what} must be 1 to ${max} characters`);
  return v as string;
}
function price(v: any, what: string): Price {
  if (v?.kind === 'fixed') return { kind: 'fixed', usd: num(v.usd, `${what} price`, 0, 1e9) };
  if (v?.kind === 'chainlink') return { kind: 'chainlink', feed: address(v.feed, `${what} price feed`) };
  return fail(`${what} price must be fixed or chainlink`);
}
const orNull = <T>(v: unknown, what: string, f: (v: any) => T): T | null => {
  if (v === null || v === undefined) return null;
  if (typeof v !== 'object' || Array.isArray(v)) fail(`${what} must be an object or null`);
  return f(v);
};

/**
 * Checks a policy from an untrusted source and returns it in its one normal form (lowercase
 * addresses, no unknown fields), so that equal policies always hash the same.
 */
export function validatePolicy(input: unknown, chainId: number, safe: Address): Policy {
  const p = input as any;
  if (!p || typeof p !== 'object') fail('not an object');
  if (p.version !== 1) fail('version must be 1');
  if (p.chainId !== chainId) fail('chainId does not match the Safe');
  if (address(p.safe, 'safe') !== safe.toLowerCase()) fail('safe does not match');
  if (!Array.isArray(p.tokens) || p.tokens.length > 40) fail('tokens must be a list of at most 40');
  if (!Array.isArray(p.allowlist) || p.allowlist.length > 500) fail('allowlist must be a list of at most 500');
  if (!Array.isArray(p.delegatecallTargets) || p.delegatecallTargets.length > 20) fail('too many delegatecall targets');
  const r = p.rules;
  if (!r || typeof r !== 'object') fail('rules missing');

  const tokens = p.tokens.map((t: any, i: number) => ({
    address: address(t?.address, `token ${i}`),
    symbol: text(t?.symbol, `token ${i} symbol`, 16),
    decimals: int(t?.decimals, `token ${i} decimals`, 0, 36),
    price: price(t?.price, `token ${i}`),
  }));
  if (new Set(tokens.map((t: any) => t.address)).size !== tokens.length) fail('a token is listed twice');
  const allowlist: AllowlistEntry[] = p.allowlist.map((a: any, i: number) => {
    if (!['recipient', 'contract', 'swap'].includes(a?.role)) fail(`allowlist ${i} role`);
    return { address: address(a?.address, `allowlist ${i}`), label: text(a?.label, `allowlist ${i} label`, 64), role: a.role };
  });
  if (new Set(allowlist.map((a) => a.address)).size !== allowlist.length) fail('an address is listed twice');
  const delegatecallTargets: Address[] = p.delegatecallTargets.map((a: unknown, i: number) => address(a, `delegatecall target ${i}`));
  if (new Set(delegatecallTargets).size !== delegatecallTargets.length) fail('a delegatecall target is listed twice');
  if (typeof r.blockUnknownDelegatecall !== 'boolean') fail('blockUnknownDelegatecall must be true or false');

  return {
    version: 1,
    chainId,
    safe: safe.toLowerCase() as Address,
    native: { symbol: text(p.native?.symbol, 'native symbol', 16), price: price(p.native?.price, 'native') },
    tokens,
    allowlist,
    delegatecallTargets,
    rules: {
      newRecipientDelay: orNull(r.newRecipientDelay, 'newRecipientDelay', (v) => ({ hours: num(v.hours, 'new recipient delay', 1, 720) })),
      outflowLimit: orNull(r.outflowLimit, 'outflowLimit', (v) => ({
        usd: num(v.usd, 'outflow limit', 0, 1e12),
        windowHours: num(v.windowHours, 'outflow window', 1, 168),
      })),
      blockUnknownDelegatecall: r.blockUnknownDelegatecall,
      confirmAbove: orNull(r.confirmAbove, 'confirmAbove', (v) => ({
        usd: num(v.usd, 'confirmation threshold', 0, 1e12),
        confirmations: int(v.confirmations, 'confirmations', 1, 20),
      })),
      authorityDelay: orNull(r.authorityDelay, 'authorityDelay', (v) => ({ hours: num(v.hours, 'authority delay', 1, 720) })),
      swapReturns: orNull(r.swapReturns, 'swapReturns', (v) => ({ minReturnPct: num(v.minReturnPct, 'swap return', 1, 100) })),
    },
  };
}
