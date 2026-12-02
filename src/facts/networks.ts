// The only per-chain facts the co-signer action depends on. This file is part of the action's
// code, so editing it changes every co-signer key. Display details live in src/chains.ts instead.
export interface Network {
  /** Average seconds per block, used to turn a time window into a block range. */
  blockTime: number;
  /** RPC hostnames are fixed here so that a caller can supply an API key but never a host. */
  alchemyHost: string;
  infuraHost: string;
}

export const NETWORKS: Record<number, Network> = {
  1: { blockTime: 12, alchemyHost: 'eth-mainnet.g.alchemy.com', infuraHost: 'mainnet.infura.io' },
  8453: { blockTime: 2, alchemyHost: 'base-mainnet.g.alchemy.com', infuraHost: 'base-mainnet.infura.io' },
  42161: { blockTime: 0.25, alchemyHost: 'arb-mainnet.g.alchemy.com', infuraHost: 'arbitrum-mainnet.infura.io' },
};

export function network(id: number): Network {
  const n = NETWORKS[id];
  if (!n) throw new Error(`unsupported chain ${id}`);
  return n;
}
