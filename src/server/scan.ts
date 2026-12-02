// The public exposure report: what a Safe's current setup would let a bad transaction do. Everything
// here is public chain data, read with the service's own providers. It never touches the co-signer.
import { erc20Abi, formatUnits, parseAbi, type PublicClient } from 'viem';
import { CHAINS, chain } from '../chains.js';
import { GUARD_SLOT } from '../facts/collect.js';
import { txFromJson } from '../policy/canonical.js';
import { decodeEffects } from '../policy/decode.js';
import type { Address, Hex } from '../policy/types.js';
import type { ProposedTx } from '../safe/sts.js';
import { safeAbi } from './onchain.js';

const FALLBACK_SLOT = '0x6c9a6c4a39284e37ed1cf53d337577d14212a4870fb976a4366c693b939918d5';
const SENTINEL = '0x0000000000000000000000000000000000000001';
const ZERO = '0x0000000000000000000000000000000000000000';
const feedAbi = parseAbi(['function latestRoundData() view returns (uint80, int256 answer, uint256, uint256, uint80)']);
/** An allowance this large is "spend everything, for ever". */
const UNLIMITED = 1n << 255n;
export const HISTORY_LIMIT = 100;

export interface Finding {
  level: 'high' | 'medium' | 'info' | 'good';
  title: string;
  detail: string;
}

export interface ScanReport {
  chainId: number;
  chain: string;
  explorer: string;
  address: Address;
  scannedAt: string;
  setup: {
    owners: number;
    threshold: number;
    version: string | null;
    modules: Address[];
    guard: Address | null;
    /** The guard is Lit Cosigner's. */
    cosigner: boolean;
    fallbackHandler: Address | null;
    nonce: number;
  };
  funds: {
    /** Value of the assets below. Other tokens are not counted. */
    usd: number;
    items: { symbol: string; amount: string; usd: number }[];
  };
  /** Null when the Safe's history could not be read. */
  history: {
    scanned: number;
    /** There is more history than was scanned. */
    truncated: boolean;
    from: string | null;
    to: string | null;
    delegatecalls: number;
    delegatecallTargets: Address[];
    authorityChanges: number;
    unlimitedApprovals: number;
    recipients: number;
    largestOutflowUsd: number;
  } | null;
  findings: Finding[];
}

const slotAddress = (word: Hex | undefined): Address | null => {
  const a = `0x${(word ?? '0x').slice(-40).padStart(40, '0')}` as Address;
  return a === ZERO ? null : a;
};

/** Chains (of the three supported) on which `address` is a Safe. */
export async function findSafe(client: (chainId: number) => PublicClient, address: Address): Promise<number[]> {
  const hits = await Promise.all(
    Object.values(CHAINS).map((c) =>
      client(c.id)
        .readContract({ address, abi: safeAbi, functionName: 'getThreshold' })
        .then((t) => (t > 0n ? c.id : null), () => null),
    ),
  );
  return hits.filter((x): x is number => x !== null);
}

export async function scanSafe(
  client: PublicClient,
  chainId: number,
  address: Address,
  cosignerGuard: Address | null,
  executed: () => Promise<ProposedTx[]>,
): Promise<ScanReport | null> {
  const c = chain(chainId);
  const read = <T>(p: Promise<T>) => p.catch(() => null);
  const balance = (token: Address) => read(client.readContract({ address: token, abi: erc20Abi, functionName: 'balanceOf', args: [address] }));
  const [owners, threshold, nonce, version, modules, guardWord, fallbackWord, native, usdc, usdt, weth, round] = await Promise.all([
    read(client.readContract({ address, abi: safeAbi, functionName: 'getOwners' })),
    read(client.readContract({ address, abi: safeAbi, functionName: 'getThreshold' })),
    read(client.readContract({ address, abi: safeAbi, functionName: 'nonce' })),
    read(client.readContract({ address, abi: safeAbi, functionName: 'VERSION' })),
    read(client.readContract({ address, abi: safeAbi, functionName: 'getModulesPaginated', args: [SENTINEL, 50n] })),
    read(client.getStorageAt({ address, slot: GUARD_SLOT as Hex })),
    read(client.getStorageAt({ address, slot: FALLBACK_SLOT })),
    read(client.getBalance({ address })),
    balance(c.usdc),
    balance(c.usdt),
    balance(c.weth),
    read(client.readContract({ address: c.nativeUsdFeed, abi: feedAbi, functionName: 'latestRoundData' })),
  ]);
  if (!owners?.length || !threshold || nonce === null) return null;

  const ethUsd = round ? Number(round[1]) / 1e8 : 0;
  const priced = [
    { symbol: c.nativeSymbol, token: null as Address | null, raw: native ?? 0n, decimals: 18, price: ethUsd },
    { symbol: 'WETH', token: c.weth, raw: weth ?? 0n, decimals: 18, price: ethUsd },
    { symbol: 'USDC', token: c.usdc, raw: usdc ?? 0n, decimals: 6, price: 1 },
    { symbol: 'USDT', token: c.usdt, raw: usdt ?? 0n, decimals: 6, price: 1 },
  ];
  const items = priced
    .filter((p) => p.raw > 0n)
    .map((p) => {
      const amount = Number(formatUnits(p.raw, p.decimals));
      return { symbol: p.symbol, amount: amount.toLocaleString('en-US', { maximumFractionDigits: amount < 100 ? 4 : 0 }), usd: amount * p.price };
    });
  const usd = items.reduce((n, i) => n + i.usd, 0);
  const priceOf = new Map<string, { decimals: number; price: number }>(priced.filter((p) => p.token).map((p) => [p.token!.toLowerCase(), p]));

  const guard = slotAddress(guardWord ?? undefined);
  const setup: ScanReport['setup'] = {
    owners: owners.length,
    threshold: Number(threshold),
    version,
    modules: (modules?.[0] ?? []).map((m) => m.toLowerCase() as Address),
    guard,
    cosigner: !!guard && !!cosignerGuard && guard.toLowerCase() === cosignerGuard.toLowerCase(),
    fallbackHandler: slotAddress(fallbackWord ?? undefined),
    nonce: Number(nonce),
  };

  let history: ScanReport['history'] = null;
  const txs = await executed().catch(() => null);
  if (txs) {
    const done = txs.filter((t) => t.isExecuted && t.isSuccessful !== false).sort((a, b) => Number(a.tx.nonce) - Number(b.tx.nonce));
    const seen = new Set<string>();
    const targets = new Set<string>();
    const h = { delegatecalls: 0, authorityChanges: 0, unlimitedApprovals: 0, largestOutflowUsd: 0 };
    for (const t of done) {
      let out = 0;
      const paid = new Set<string>();
      for (const e of decodeEffects(txFromJson(t.tx), { safe: address, guard: cosignerGuard })) {
        if (e.kind === 'delegatecall') {
          h.delegatecalls++;
          targets.add(e.to);
        } else if (e.kind === 'authority') h.authorityChanges++;
        else if (e.kind === 'erc20Approve' && e.amount >= UNLIMITED) h.unlimitedApprovals++;
        else if (e.kind === 'nativeTransfer') {
          out += Number(formatUnits(e.amount, 18)) * ethUsd;
          paid.add(e.to);
        } else if (e.kind === 'erc20Transfer') {
          const p = priceOf.get(e.token);
          if (p) out += Number(formatUnits(e.amount, p.decimals)) * p.price;
          paid.add(e.to);
        }
      }
      for (const to of paid) seen.add(to);
      h.largestOutflowUsd = Math.max(h.largestOutflowUsd, out);
    }
    history = {
      scanned: done.length,
      truncated: txs.length >= HISTORY_LIMIT,
      from: done[0]?.executionDate ?? null,
      to: done.at(-1)?.executionDate ?? null,
      delegatecallTargets: [...targets].slice(0, 10) as Address[],
      recipients: seen.size,
      ...h,
    };
  }

  return {
    chainId,
    chain: c.name,
    explorer: c.explorer,
    address,
    scannedAt: new Date().toISOString(),
    setup,
    funds: { usd, items },
    history,
    findings: findings(setup, usd, history),
  };
}

const money = (n: number) => `$${n.toLocaleString('en-US', { maximumFractionDigits: n < 100 ? 2 : 0 })}`;
const plural = (n: number, one: string, many = `${one}s`) => `${n.toLocaleString('en-US')} ${n === 1 ? one : many}`;

/** Major and minor version, e.g. [1, 4] for "1.4.1+L2". */
function versionOf(v: string | null): [number, number] | null {
  const m = v?.match(/^(\d+)\.(\d+)/);
  return m ? [Number(m[1]), Number(m[2])] : null;
}

export function findings(setup: ScanReport['setup'], usd: number, history: ScanReport['history']): Finding[] {
  const out: Finding[] = [];
  const { threshold: m, owners: n } = setup;
  const v = versionOf(setup.version);
  const atStake = usd >= 1 ? `the ${money(usd)} counted here, and every other token it holds` : 'everything it holds';

  if (setup.cosigner) {
    out.push({ level: 'good', title: 'Lit Cosigner’s guard is installed', detail: 'Transactions from this Safe need the co-signer’s approval as well as the owners’ signatures.' });
  } else if (setup.guard) {
    out.push({ level: 'info', title: 'A transaction guard is installed', detail: `Transactions are checked by the contract at ${setup.guard}. This report cannot tell what it checks.` });
  } else if (m === 1) {
    out.push({
      level: 'high',
      title: 'One key controls this Safe',
      detail: `Any one of the ${plural(n, 'owner')} can move ${atStake} in a single transaction. One stolen key or one mistaken signature is enough.`,
    });
  } else {
    out.push({
      level: 'high',
      title: `Nothing checks a transaction once ${m} owners have signed it`,
      detail: `The Safe executes whatever ${m} of its ${n} owners sign. Owners sign what their screens show them, so a compromised signing page or ${m} compromised devices can move ${atStake}, in one transaction. That is how Bybit lost $1.46 billion from a Safe in February 2025.`,
    });
  }

  if (!setup.cosigner && m > 1 && m * 2 <= n) {
    out.push({
      level: 'medium',
      title: `${m} of ${n} is not a majority of the owners`,
      detail: `An attacker needs to reach only ${m} of the ${n} owners. Each owner beyond the threshold is one more device to attack without making an attack any harder.`,
    });
  }

  if (setup.modules.length) {
    const old = !v || v[0] < 1 || (v[0] === 1 && v[1] < 5);
    out.push({
      level: 'high',
      title: `${plural(setup.modules.length, 'module')} can move funds without owner signatures`,
      detail: `A module is a contract allowed to send transactions from the Safe by itself. Whoever controls ${setup.modules.length === 1 ? 'it' : 'one'} controls the funds.${old ? ' On this Safe version, module transactions also skip any guard.' : ''} Check that each one is still needed: ${setup.modules.join(', ')}.`,
    });
  }

  if (v && (v[0] < 1 || (v[0] === 1 && v[1] < 3))) {
    out.push({
      level: 'medium',
      title: `Safe version ${setup.version} cannot use a guard`,
      detail: 'Transaction guards arrived in version 1.3.0. Until the Safe is upgraded, nothing can be placed between the owners’ signatures and execution.',
    });
  }

  if (history) {
    const span = history.truncated ? `its last ${history.scanned} transactions` : `all ${plural(history.scanned, 'transaction')} it has made`;
    if (history.delegatecalls) {
      out.push({
        level: 'medium',
        title: `${plural(history.delegatecalls, 'DELEGATECALL')} to contracts other than the standard batch contract`,
        detail: `In ${span}, the Safe ran outside code with full control of itself ${plural(history.delegatecalls, 'time')}, across ${plural(history.delegatecallTargets.length, 'contract')}. A DELEGATECALL can replace the Safe’s owners or its code. Signers who are used to approving them are less likely to question the next one.`,
      });
    }
    if (history.unlimitedApprovals) {
      out.push({
        level: 'medium',
        title: `${plural(history.unlimitedApprovals, 'unlimited token approval')}`,
        detail: `In ${span}, the Safe let another contract spend an unlimited amount of a token ${plural(history.unlimitedApprovals, 'time')}. If one of those contracts is ever compromised, it can take the Safe’s whole balance of that token. Approvals stay in force until revoked.`,
      });
    }
    if (history.authorityChanges) {
      out.push({
        level: 'info',
        title: `${plural(history.authorityChanges, 'change')} to who controls the Safe`,
        detail: `In ${span}, owners, the threshold, modules or the guard were changed ${plural(history.authorityChanges, 'time')}, each taking effect immediately. A malicious change of this kind is how an attacker turns one bad signature into permanent control.`,
      });
    }
    if (history.scanned) {
      out.push({
        level: 'info',
        title: history.largestOutflowUsd >= 1 ? `Largest single payment: ${money(history.largestOutflowUsd)}` : 'No priced payments in the scanned history',
        detail:
          `In ${span}, the Safe paid ${plural(history.recipients, 'different address', 'different addresses')}.` +
          (history.largestOutflowUsd >= 1 ? ` A daily limit a little above ${money(history.largestOutflowUsd)} would not have interrupted any of it.` : '') +
          ' Amounts use today’s prices and count ETH, WETH, USDC and USDT only.',
      });
    }
  }
  return out;
}
