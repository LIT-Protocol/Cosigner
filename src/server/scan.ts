// The public exposure report: what a Safe's current setup would let a bad transaction do. Everything
// here is public chain data, read with the service's own providers. It never touches the co-signer.
import { erc20Abi, formatUnits, parseAbi, type PublicClient } from 'viem';
import { CHAINS, chain } from '../chains.js';
import { GUARD_SLOT } from '../facts/collect.js';
import { txFromJson } from '../policy/canonical.js';
import { decodeEffects } from '../policy/decode.js';
import type { Address, Hex } from '../policy/types.js';
import type { ProposedTx } from '../safe/sts.js';
import { guardAbi, safeAbi } from './onchain.js';

const FALLBACK_SLOT = '0x6c9a6c4a39284e37ed1cf53d337577d14212a4870fb976a4366c693b939918d5';
const SENTINEL = '0x0000000000000000000000000000000000000001';
const ZERO = '0x0000000000000000000000000000000000000000';
const feedAbi = parseAbi(['function latestRoundData() view returns (uint80, int256 answer, uint256, uint256, uint80)']);
/** Safes older than 1.1.0 list their modules with this instead of getModulesPaginated. */
const oldModulesAbi = parseAbi(['function getModules() view returns (address[])']);
/** An approval this large is "spend everything, for ever" (includes Permit2 uint160 max). */
const UNLIMITED = 1n << 128n;
/** An allowance still this large has not been revoked or used up. Some tokens count down from the maximum. */
const STILL_UNLIMITED = 1n << 128n;
/** Approvals checked against the chain per report. */
const APPROVAL_CHECKS = 25;
const DAY_MS = 24 * 3600 * 1000;
/**
 * Safe's own libraries, which are meant to be reached by DELEGATECALL: MultiSend and SignMessageLib,
 * versions 1.3.0 (both deployments) and 1.4.1. The report does not count calls to them as outside code.
 */
const SAFE_LIBRARIES: readonly string[] = [
  '0xa238cbeb142c10ef7ad8442c6d1f9e89e07e7761',
  '0x998739bfdaadde7c933b942a68053933098f9eda',
  '0x38869bf66a61cf6bdb996a6ae40d5853fd43b526',
  '0xa65387f16b013cf2af4605ad8aa5ec25a2cba3a2',
  '0x98ffbbf51bb33a056b08ddf711f289936aaff717',
  '0xd53cd0ab83d845ac265be939c57f53ad838012c9',
];
/** What each call a Safe makes to itself changes, for the report's wording. */
const CONTROL: Record<string, keyof ControlChanges> = {
  addOwnerWithThreshold: 'owners',
  removeOwner: 'owners',
  swapOwner: 'owners',
  changeThreshold: 'threshold',
  enableModule: 'modules',
  disableModule: 'modules',
  setGuard: 'guard',
  setModuleGuard: 'guard',
};

export interface ControlChanges {
  owners: number;
  threshold: number;
  modules: number;
  guard: number;
  other: number;
}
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
  unavailable: string[];
  setup: {
    owners: number;
    threshold: number;
    version: string | null;
    modules: Address[] | null;
    /** An absent field means the slot could not be read. Null means the slot is empty. */
    guard?: Address | null;
    /** The guard is Lit Cosigner's. */
    cosigner: boolean | null;
    fallbackHandler?: Address | null;
    nonce: number;
  };
  funds: {
    /** Value of the assets below. Other tokens are not counted. */
    usd: number | null;
    items: { symbol: string; amount: string; usd: number | null }[];
  };
  /** Null when the Safe's history could not be read. */
  history: {
    scanned: number;
    /** There is more history than was scanned. */
    truncated: boolean;
    from: string | null;
    to: string | null;
    /** DELEGATECALLs to anything but Safe's own batch and signing libraries. */
    delegatecalls: number;
    delegatecallTargets: Address[];
    /** Changes the Safe made to its own owners, threshold, modules or guard. */
    authorityChanges: number;
    control: ControlChanges;
    /** Unlimited approvals granted in the scanned history that the chain says are still in force. */
    unlimitedApprovals: number | null;
    unlimitedSpenders: Address[];
    /** Addresses paid in ETH, WETH, USDC or USDT. */
    recipients: number;
    largestOutflowUsd: number;
    /** The most paid out in any 24 hours. */
    largestDayUsd: number;
  } | null;
  findings: Finding[];
}

const slotAddress = (word: Hex | undefined): Address | null => {
  const a = `0x${(word ?? '').replace(/^0x/i, '').toLowerCase().padStart(64, '0').slice(-40)}` as Address;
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
  const [owners, threshold, nonce, version, modulePage, guardWord, fallbackWord, cosignerEnforcing, native, usdc, usdt, weth, round] = await Promise.all([
    read(client.readContract({ address, abi: safeAbi, functionName: 'getOwners' })),
    read(client.readContract({ address, abi: safeAbi, functionName: 'getThreshold' })),
    read(client.readContract({ address, abi: safeAbi, functionName: 'nonce' })),
    read(client.readContract({ address, abi: safeAbi, functionName: 'VERSION' })),
    read(client.readContract({ address, abi: safeAbi, functionName: 'getModulesPaginated', args: [SENTINEL, 50n] })),
    read(client.getStorageAt({ address, slot: GUARD_SLOT as Hex })),
    read(client.getStorageAt({ address, slot: FALLBACK_SLOT })),
    cosignerGuard ? read(client.readContract({ address: cosignerGuard, abi: guardAbi, functionName: 'enforcing', args: [address] })) : Promise.resolve(null),
    read(client.getBalance({ address })),
    balance(c.usdc),
    balance(c.usdt),
    balance(c.weth),
    read(client.readContract({ address: c.nativeUsdFeed, abi: feedAbi, functionName: 'latestRoundData' })),
  ]);
  if (!owners?.length || !threshold || nonce === null) return null;

  const unavailable: string[] = [];
  if (!version) unavailable.push('Safe version');
  const modules = modulePage?.[0] ?? await read(client.readContract({ address, abi: oldModulesAbi, functionName: 'getModules' }));
  if (!modules) unavailable.push('enabled modules');
  if (modulePage && modulePage[1] !== SENTINEL) unavailable.push('modules beyond the first 50');
  const guard = guardWord == null ? undefined : slotAddress(guardWord);
  if (guard === undefined) unavailable.push('transaction guard');
  if (fallbackWord == null) unavailable.push('fallback handler');
  const isCosigner = !!guard && guard === cosignerGuard?.toLowerCase();
  if (isCosigner && cosignerEnforcing === null) unavailable.push('Cosigner enforcement status');

  const ethUsd = round && round[1] > 0n ? Number(round[1]) / 1e8 : null;
  if (ethUsd === null) unavailable.push('ETH price');
  const priced = [
    { symbol: c.nativeSymbol, token: null, raw: native, decimals: 18, price: ethUsd },
    { symbol: 'WETH', token: c.weth, raw: weth, decimals: 18, price: ethUsd },
    { symbol: 'USDC', token: c.usdc, raw: usdc, decimals: 6, price: 1 },
    { symbol: 'USDT', token: c.usdt, raw: usdt, decimals: 6, price: 1 },
  ];
  const items: ScanReport['funds']['items'] = [];
  for (const asset of priced) {
    if (asset.raw === null) {
      unavailable.push(`${asset.symbol} balance`);
    } else if (asset.raw > 0n) {
      const units = Number(formatUnits(asset.raw, asset.decimals));
      const amount = units.toLocaleString('en-US', { maximumFractionDigits: units < 100 ? 4 : 0 });
      items.push({ symbol: asset.symbol, amount, usd: asset.price === null ? null : units * asset.price });
    }
  }
  const usd = priced.some((asset) => asset.raw === null || asset.price === null)
    ? null
    : items.reduce((n, item) => n + item.usd!, 0);
  const priceOf = new Map(priced.map((asset) => [asset.token?.toLowerCase(), asset]));

  const setup: ScanReport['setup'] = {
    owners: owners.length,
    threshold: Number(threshold),
    version,
    modules: modules?.map((m) => m.toLowerCase() as Address) ?? null,
    guard,
    cosigner: guard === undefined ? null : isCosigner && cosignerEnforcing,
    fallbackHandler: fallbackWord == null ? undefined : slotAddress(fallbackWord),
    nonce: Number(nonce),
  };

  let history: ScanReport['history'] = null;
  const txs = await executed().catch(() => null);
  if (!txs) unavailable.push('transaction history');
  if (txs) {
    const done = txs.filter((t) => t.isExecuted && t.isSuccessful !== false).sort((a, b) => Number(a.tx.nonce) - Number(b.tx.nonce));
    const seen = new Set<string>();
    const targets = new Set<string>();
    const control: ControlChanges = { owners: 0, threshold: 0, modules: 0, guard: 0, other: 0 };
    /** token|spender of every unlimited approval, to be checked against the chain. */
    const approvals = new Set<string>();
    const days: { at: number; usd: number }[] = [];
    const h = { delegatecalls: 0, authorityChanges: 0, largestOutflowUsd: 0 };
    for (const t of done) {
      let parsed;
      try {
        parsed = txFromJson(t.tx);
      } catch {
        continue;
      }
      let out = 0;
      const paid = new Set<string>();
      for (const e of decodeEffects(parsed, { safe: address, guard: cosignerGuard })) {
        if (e.kind === 'delegatecall') {
          if (SAFE_LIBRARIES.includes(e.to)) continue;
          h.delegatecalls++;
          targets.add(e.to);
        } else if (e.kind === 'authority') {
          // Changes to the co-signer arrangement are the guard's business, not a change of control.
          if (e.target !== address.toLowerCase()) continue;
          h.authorityChanges++;
          control[CONTROL[e.action] ?? 'other']++;
        } else if (e.kind === 'erc20Approve') {
          if (e.amount >= UNLIMITED) approvals.add(`${e.token}|${e.spender}`);
        } else if (e.kind === 'nativeTransfer' && ethUsd !== null) {
          out += Number(formatUnits(e.amount, 18)) * ethUsd;
          paid.add(e.to);
        } else if (e.kind === 'erc20Transfer') {
          const p = priceOf.get(e.token);
          if (p?.price == null) continue;
          out += Number(formatUnits(e.amount, p.decimals)) * p.price;
          paid.add(e.to);
        }
      }
      if (out > 0) {
        for (const to of paid) seen.add(to);
        const at = t.executionDate ? Date.parse(t.executionDate) : NaN;
        if (!Number.isNaN(at)) days.push({ at, usd: out });
      }
      h.largestOutflowUsd = Math.max(h.largestOutflowUsd, out);
    }

    // An approval in the history may since have been revoked, so each is checked against the chain.
    const pairs = [...approvals].slice(0, APPROVAL_CHECKS).map((k) => k.split('|') as [Address, Address]);
    const allowances = await Promise.all(
      pairs.map(([token, spender]) => read(client.readContract({ address: token, abi: erc20Abi, functionName: 'allowance', args: [address, spender] }))),
    );
    const partialAllowances = allowances.includes(null) || approvals.size > pairs.length;
    if (partialAllowances) unavailable.push('some token allowances');
    const live = pairs.filter((_, i) => allowances[i] != null && allowances[i] >= STILL_UNLIMITED);

    history = {
      scanned: done.length,
      truncated: txs.length >= HISTORY_LIMIT,
      from: done[0]?.executionDate ?? null,
      to: done.at(-1)?.executionDate ?? null,
      delegatecallTargets: [...targets] as Address[],
      control,
      unlimitedApprovals: partialAllowances && !live.length ? null : live.length,
      unlimitedSpenders: [...new Set(live.map(([, spender]) => spender))],
      recipients: seen.size,
      largestDayUsd: Math.max(largestWindow(days), h.largestOutflowUsd),
      ...h,
    };
  }

  return {
    chainId,
    chain: c.name,
    explorer: c.explorer,
    address,
    scannedAt: new Date().toISOString(),
    unavailable,
    setup,
    funds: { usd, items },
    history,
    findings: findings(setup, usd, history),
  };
}

/** The largest total paid out in any 24 hours. */
export function largestWindow(payments: { at: number; usd: number }[]): number {
  const sorted = [...payments].sort((a, b) => a.at - b.at);
  let best = 0;
  let sum = 0;
  let start = 0;
  for (const p of sorted) {
    sum += p.usd;
    while (p.at - sorted[start]!.at >= DAY_MS) sum -= sorted[start++]!.usd;
    best = Math.max(best, sum);
  }
  return best;
}

const money = (n: number) => `$${n.toLocaleString('en-US', { maximumFractionDigits: n < 100 ? 2 : 0 })}`;
const plural = (n: number, one: string, many = `${one}s`) => `${n.toLocaleString('en-US')} ${n === 1 ? one : many}`;

/** Major and minor version, e.g. [1, 4] for "1.4.1+L2". */
function versionOf(v: string | null): [number, number] | null {
  const m = v?.match(/^(\d+)\.(\d+)/);
  return m ? [Number(m[1]), Number(m[2])] : null;
}

/** "2 owner changes, 1 threshold change and 1 module change". */
function controlSummary(c: ControlChanges): string {
  const parts = [
    c.owners ? plural(c.owners, 'owner change') : '',
    c.threshold ? plural(c.threshold, 'threshold change') : '',
    c.modules ? plural(c.modules, 'module change') : '',
    c.guard ? plural(c.guard, 'guard change') : '',
    c.other ? plural(c.other, 'other settings change') : '',
  ].filter(Boolean);
  return parts.length > 1 ? `${parts.slice(0, -1).join(', ')} and ${parts.at(-1)}` : (parts[0] ?? '');
}

const listed = (addresses: string[], max = 5) =>
  addresses.slice(0, max).join(', ') + (addresses.length > max ? ` and ${addresses.length - max} more` : '');

const ORDER: Record<Finding['level'], number> = { high: 0, medium: 1, good: 2, info: 3 };

/**
 * What the report says about a Safe. A finding is listed only when it tells the reader something
 * about this Safe they could act on; a check that found nothing says nothing.
 */
export function findings(setup: ScanReport['setup'], usd: number | null, history: ScanReport['history']): Finding[] {
  const out: Finding[] = [];
  const { threshold: m, owners: n } = setup;
  const v = versionOf(setup.version);
  const atStake = usd !== null && usd >= 1 ? `the ${money(usd)} counted here, and every other token it holds` : 'everything it holds';
  const signers = m === n ? (n === 2 ? 'both owners' : `all ${n} owners`) : `${m} of its ${n} owners`;

  if (setup.cosigner) {
    out.push({ level: 'good', title: 'Lit Cosigner’s guard is installed', detail: 'Transactions from this Safe need the co-signer’s approval as well as the owners’ signatures.' });
  } else if (setup.guard !== undefined && setup.cosigner !== null) {
    if (setup.guard) {
      out.push({ level: 'info', title: 'A transaction guard is installed', detail: `Transactions are checked by the contract at ${setup.guard}. This report cannot tell what it checks.` });
    }
    if (m === 1) {
      out.push({
        level: 'high',
        title: 'One key controls this Safe',
        detail:
          `${n === 1 ? 'Its only owner' : `Any one of the ${n} owners`} can move ${atStake}, in a single transaction. ` +
          (setup.guard ? 'The guard is the only other check.' : 'One stolen key or one mistaken signature is enough.'),
      });
    } else if (!setup.guard) {
      out.push({
        level: 'high',
        title: `Nothing checks a transaction once ${m} owners have signed it`,
        detail: `The Safe executes whatever ${signers} sign. Owners sign what their screens show them, so a compromised signing page or ${m} compromised devices can move ${atStake}, in one transaction. That is how Bybit lost $1.46 billion from a Safe in February 2025.`,
      });
    }
  }

  if (m > 1 && m === n) {
    out.push({
      level: 'medium',
      title: 'One lost key locks this Safe',
      detail: `Every transaction needs ${signers}. If one of them loses a key, nothing can be signed again, including the change that would replace that owner.`,
    });
  } else if (!setup.cosigner && m > 1 && m * 2 <= n) {
    out.push({
      level: 'medium',
      title: `${m} of ${n} is not a majority of the owners`,
      detail: `An attacker needs to reach only ${m} of the ${n} owners. Each owner beyond the threshold is one more device to attack without making an attack any harder.`,
    });
  }

  if (setup.modules?.length) {
    const skipsGuard = !!v && (v[0] < 1 || (v[0] === 1 && v[1] < 5));
    out.push({
      level: 'high',
      title: `${plural(setup.modules.length, 'module')} can move funds without owner signatures`,
      detail: `A module is a contract allowed to send transactions from the Safe by itself. Whoever controls ${setup.modules.length === 1 ? 'it' : 'one'} controls the funds.${skipsGuard ? ` On Safe ${setup.version}, module transactions also skip any guard.` : ''} Check that ${setup.modules.length === 1 ? 'it is' : 'each one is'} still needed: ${listed(setup.modules)}.`,
    });
  }

  if (v && (v[0] < 1 || (v[0] === 1 && v[1] < 3))) {
    out.push({
      level: 'medium',
      title: `Safe version ${setup.version} cannot use a guard`,
      detail: 'Transaction guards arrived in version 1.3.0. Until the Safe is upgraded, nothing can be placed between the owners’ signatures and execution.',
    });
  }

  if (history?.scanned) {
    const span = history.truncated ? `its last ${history.scanned} transactions` : history.scanned === 1 ? 'its one transaction' : `its ${history.scanned} transactions`;
    if (history.delegatecalls) {
      out.push({
        level: 'medium',
        title: `${plural(history.delegatecalls, 'DELEGATECALL')} to outside code`,
        detail: `In ${span}, the Safe ran code from ${plural(history.delegatecallTargets.length, 'contract')} outside Safe’s own libraries with full control of itself${history.delegatecalls > 1 ? `, ${history.delegatecalls} times in all` : ''}. A DELEGATECALL can replace the Safe’s owners or its code. Signers who are used to approving them are less likely to question the next one.`,
      });
    }
    if (history.unlimitedApprovals) {
      const spenders = history.unlimitedSpenders ?? [];
      out.push({
        level: 'medium',
        title: `${plural(history.unlimitedApprovals, 'unlimited token approval')} still in force`,
        detail: `Approvals given in ${span} still let ${spenders.length === 1 ? 'one contract' : `${spenders.length} contracts`} spend an unlimited amount of a token from this Safe. If ${spenders.length === 1 ? 'it is' : 'one is'} ever compromised, it can take the Safe’s whole balance of that token. Revoke any that are no longer used: ${listed(spenders, 3)}.`,
      });
    }
    // Behind the co-signer these changes are delayed, and one of them is the co-signer's own installation.
    if (history.authorityChanges && !setup.cosigner) {
      const what = history.control ? controlSummary(history.control) : plural(history.authorityChanges, 'change');
      out.push({
        level: 'info',
        title: `${plural(history.authorityChanges, 'change')} to who controls the Safe`,
        detail: `In ${span}: ${what}. ${history.authorityChanges === 1 ? 'It' : 'Each'} took effect the moment it executed. A malicious change of this kind is how an attacker turns one bad signature into permanent control.`,
      });
    }
    // Payments are worth a line only when some could be priced, and a daily limit that fits them
    // would hold back some of what the Safe is known to hold.
    const day = history.largestDayUsd ?? history.largestOutflowUsd;
    if (usd !== null && day >= 1 && history.recipients > 0 && !(usd >= 1 && day >= usd)) {
      out.push({
        level: 'info',
        title: `Most paid out in any 24 hours: ${money(day)}`,
        detail:
          `In ${span}, the Safe paid ${plural(history.recipients, 'address', 'addresses')}` +
          (day - history.largestOutflowUsd >= 1 ? `, and its largest single payment was ${money(history.largestOutflowUsd)}` : '') +
          `. A daily limit above ${money(day)} would not have interrupted any of it. Amounts use today’s prices and count ETH, WETH, USDC and USDT only.`,
      });
    }
  }
  return out.sort((a, b) => ORDER[a.level] - ORDER[b.level]);
}
