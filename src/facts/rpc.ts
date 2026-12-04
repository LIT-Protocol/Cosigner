import { network } from './networks.js';
import { canonicalJson } from '../policy/canonical.js';

export interface Provider {
  name: string;
  url: string;
}

export interface RpcKeys {
  alchemy?: string;
  infura?: string;
}

/** Builds provider URLs from fixed hostnames. Keys are billing credentials, not trust anchors. */
export function providersFor(chainId: number, keys: RpcKeys): Provider[] {
  const c = network(chainId);
  const safeKey = (k: string) => {
    if (!/^[A-Za-z0-9_-]{8,128}$/.test(k)) throw new Error('malformed RPC key');
    return k;
  };
  const out: Provider[] = [];
  if (keys.alchemy) out.push({ name: 'alchemy', url: `https://${c.alchemyHost}/v2/${safeKey(keys.alchemy)}` });
  if (keys.infura) out.push({ name: 'infura', url: `https://${c.infuraHost}/v3/${safeKey(keys.infura)}` });
  return out;
}

export interface RpcCall {
  method: string;
  params: unknown[];
  /** Reduces a result to the part providers must agree on. Defaults to the whole result. */
  normalize?: (result: any) => unknown;
}

type FetchLike = (url: string, init: { method: string; headers: Record<string, string>; body: string; signal?: AbortSignal }) => Promise<any>;

const sleep = (ms: number) => new Promise((r) => setTimeout(r, ms));
const timeoutSignal = (ms: number): AbortSignal | undefined =>
  typeof AbortSignal !== 'undefined' && typeof AbortSignal.timeout === 'function' ? AbortSignal.timeout(ms) : undefined;

/** One HTTP request carrying every call. Retries transport and rate-limit failures, not RPC errors. */
async function batch(fetchFn: FetchLike, p: Provider, calls: RpcCall[]): Promise<unknown[]> {
  const body = calls.map((c, id) => ({ jsonrpc: '2.0', id, method: c.method, params: c.params }));
  let last = '';
  for (let attempt = 0; attempt < 4; attempt++) {
    if (attempt) await sleep(500 * 3 ** (attempt - 1));
    let json: any;
    try {
      const signal = timeoutSignal(20_000);
      const res = await fetchFn(p.url, {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify(body),
        ...(signal ? { signal } : {}),
      });
      if (!res.ok) {
        last = `HTTP ${res.status}`;
        continue;
      }
      json = await res.json();
    } catch (e) {
      last = (e as Error).message;
      continue;
    }
    const replies: any[] = Array.isArray(json) ? json : [json];
    const byId = new Map<unknown, any>(replies.map((r) => [r?.id, r]));
    if (!calls.every((_, id) => byId.has(id))) {
      // A reply with no matching ids is the provider refusing the whole batch (rate limit).
      last = JSON.stringify(json).slice(0, 200);
      continue;
    }
    return calls.map((c, id) => {
      const r = byId.get(id);
      if (r.error) throw new Error(`${p.name}: ${c.method} failed: ${r.error.message ?? JSON.stringify(r.error)}`);
      return c.normalize ? c.normalize(r.result) : r.result;
    });
  }
  throw new Error(`${p.name}: no usable reply (${last})`);
}

/**
 * Sends the same batch to every provider and returns the results only if all of them agree on
 * every call. One HTTP request per provider.
 */
export async function quorumBatch(
  fetchFn: FetchLike,
  providers: Provider[],
  calls: RpcCall[],
  minProviders = 2,
): Promise<unknown[]> {
  if (providers.length < minProviders) {
    throw new Error(`need ${minProviders} RPC providers, have ${providers.length}`);
  }
  const all = await Promise.all(providers.map((p) => batch(fetchFn, p, calls)));
  const first = all[0]!;
  for (let i = 1; i < all.length; i++) {
    for (let c = 0; c < calls.length; c++) {
      if (canonicalJson(first[c]) !== canonicalJson(all[i]![c])) {
        throw new Error(
          `providers disagree on ${calls[c]!.method}: ${providers[0]!.name} and ${providers[i]!.name} returned different results`,
        );
      }
    }
  }
  return first;
}

/** The highest block every provider has. All facts are then read at this one block. */
export async function commonBlock(fetchFn: FetchLike, providers: Provider[], minProviders = 2): Promise<bigint> {
  if (providers.length < minProviders) {
    throw new Error(`need ${minProviders} RPC providers, have ${providers.length}`);
  }
  const heads = await Promise.all(
    providers.map(async (p) => BigInt((await batch(fetchFn, p, [{ method: 'eth_blockNumber', params: [] }]))[0] as string)),
  );
  const min = heads.reduce((a, b) => (a < b ? a : b));
  // One block back, so a provider whose replicas lag slightly still has it.
  return min > 0n ? min - 1n : 0n;
}
