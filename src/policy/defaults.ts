import { chain } from '../chains.js';
import type { Address, Policy } from './types.js';

/** The six standard rules, with the starting values a new Safe gets. */
export function defaultPolicy(chainId: number, safe: Address): Policy {
  const c = chain(chainId);
  return {
    version: 1,
    chainId,
    safe: safe.toLowerCase() as Address,
    native: { symbol: c.nativeSymbol, price: { kind: 'chainlink', feed: c.nativeUsdFeed } },
    tokens: [
      { address: c.usdc, symbol: 'USDC', decimals: 6, price: { kind: 'fixed', usd: 1 } },
      { address: c.usdt, symbol: 'USDT', decimals: 6, price: { kind: 'fixed', usd: 1 } },
      { address: c.weth, symbol: 'WETH', decimals: 18, price: { kind: 'chainlink', feed: c.nativeUsdFeed } },
    ],
    allowlist: [],
    delegatecallTargets: [],
    rules: {
      newRecipientDelay: { hours: 24 },
      outflowLimit: { usd: 250_000, windowHours: 24 },
      blockUnknownDelegatecall: true,
      // Off until passkey confirmation is built; turning it on now would hold large payments forever.
      confirmAbove: null,
      authorityDelay: { hours: 48 },
      swapReturns: { minReturnPct: 90 },
    },
  };
}
