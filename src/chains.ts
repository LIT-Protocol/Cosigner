import type { Address } from './policy/types.js';

export interface Chain {
  id: number;
  name: string;
  /** Short name used by the Safe Transaction Service. */
  safeSlug: string;
  /** Average seconds per block, used to turn a time window into a block range. */
  blockTime: number;
  /** RPC hostnames are fixed here so that a caller can supply an API key but never a host. */
  alchemyHost: string;
  infuraHost: string;
  nativeSymbol: string;
  /** Chainlink native/USD feed. */
  nativeUsdFeed: Address;
  usdc: Address;
  usdt: Address;
  weth: Address;
  explorer: string;
}

export const CHAINS: Record<number, Chain> = {
  1: {
    id: 1,
    name: 'Ethereum',
    safeSlug: 'eth',
    blockTime: 12,
    alchemyHost: 'eth-mainnet.g.alchemy.com',
    infuraHost: 'mainnet.infura.io',
    nativeSymbol: 'ETH',
    nativeUsdFeed: '0x5f4ec3df9cbd43714fe2740f5e3616155c5b8419',
    usdc: '0xa0b86991c6218b36c1d19d4a2e9eb0ce3606eb48',
    usdt: '0xdac17f958d2ee523a2206206994597c13d831ec7',
    weth: '0xc02aaa39b223fe8d0a0e5c4f27ead9083c756cc2',
    explorer: 'https://etherscan.io',
  },
  8453: {
    id: 8453,
    name: 'Base',
    safeSlug: 'base',
    blockTime: 2,
    alchemyHost: 'base-mainnet.g.alchemy.com',
    infuraHost: 'base-mainnet.infura.io',
    nativeSymbol: 'ETH',
    nativeUsdFeed: '0x71041dddad3595f9ced3dccfbe3d1f4b0a16bb70',
    usdc: '0x833589fcd6edb6e08f4c7c32d4f71b54bda02913',
    usdt: '0xfde4c96c8593536e31f229ea8f37b2ada2699bb2',
    weth: '0x4200000000000000000000000000000000000006',
    explorer: 'https://basescan.org',
  },
  42161: {
    id: 42161,
    name: 'Arbitrum',
    safeSlug: 'arb1',
    blockTime: 0.25,
    alchemyHost: 'arb-mainnet.g.alchemy.com',
    infuraHost: 'arbitrum-mainnet.infura.io',
    nativeSymbol: 'ETH',
    nativeUsdFeed: '0x639fe6ab55c921f74e7fac1ee960c0b6293ba612',
    usdc: '0xaf88d065e77c8cc2239327c5edb3a432268e5831',
    usdt: '0xfd086bc7cd5c481dcc9c85ebe478a1c0b69fcbb9',
    weth: '0x82af49447d8a07e3bd95bd0d56f35241523fbab1',
    explorer: 'https://arbiscan.io',
  },
};

export function chain(id: number): Chain {
  const c = CHAINS[id];
  if (!c) throw new Error(`unsupported chain ${id}`);
  return c;
}
