import { decodeAbiParameters, encodeAbiParameters, encodeFunctionData, keccak256, pad, toHex } from 'viem';
import { network } from './networks.js';
import { SIM_HELPER_CODE } from '../generated/contracts.js';
import { decodeEffects } from '../policy/decode.js';
import { declaredOutflow, outflowOf, toUnits } from '../policy/evaluate.js';
import type { Address, Effect, Facts, Hex, Policy, SafeTx } from '../policy/types.js';
import { safeTxHash } from '../safe/hash.js';
import { commonBlock, quorumBatch, type Provider, type RpcCall } from './rpc.js';

const lc = (a: string) => a.toLowerCase();

/** Scratch address the simulation helper is injected at. Nothing lives there on any chain. */
const SIM_ADDRESS = '0x00000000000000000000000000000000c0516ee5' as Address;
/** keccak256("guard_manager.guard.address"), where a Safe keeps its guard. */
export const GUARD_SLOT = '0x4a204f620c8c5ccdca3fd54d003badd85ba500436a431f0cbda4f558c93c34c8';
const TRANSFER_TOPIC = '0xddf252ad1be2c89b69c2b068fc378daa952ba7f163c4a11628f55a4df523b3ef';
const EXECUTION_SUCCESS_TOPIC = '0x442e715f626346e8c54381002da614f62bee8d27386535b2521ec8540898556e';
const EXECUTION_FAILURE_TOPIC = '0x23428b18acfb3ea64b08dc0c1d296ea9c09702c09083ca5272e64d115b687d23';
/** SafeReceived(address indexed sender, uint256 value): the Safe's own record of native value arriving. */
const SAFE_RECEIVED_TOPIC = '0x3d0ce9bfc3ed7d6862dbb28b2dea94561fe714a1b4d019aa8af39730d1ad7c3d';
/** Most history receipts one evaluation will fetch. A Safe busier than this in one window is refused. */
const MAX_RECEIPTS = 40;
/** Extra receipt budget reserved for prior-payment evidence so history cannot starve it. */
const MAX_PRIOR_RECEIPTS = 10;
const WORD_HEX = /^0x[0-9a-f]{64}$/;
const normHex = (v: unknown) => (typeof v === 'string' ? v.toLowerCase() : v);
const slotAddr = (word: string) => `0x${word.replace(/^0x/i, '').toLowerCase().padStart(64, '0').slice(-40)}` as Address;
/** A price older than this is treated as missing. Chainlink stablecoin feeds beat once a day. */
const MAX_PRICE_AGE = 26 * 3600;

const SAFE_ABI = [
  { type: 'function', name: 'nonce', stateMutability: 'view', inputs: [], outputs: [{ type: 'uint256' }] },
  {
    type: 'function',
    name: 'execTransaction',
    stateMutability: 'payable',
    inputs: [
      { name: 'to', type: 'address' },
      { name: 'value', type: 'uint256' },
      { name: 'data', type: 'bytes' },
      { name: 'operation', type: 'uint8' },
      { name: 'safeTxGas', type: 'uint256' },
      { name: 'baseGas', type: 'uint256' },
      { name: 'gasPrice', type: 'uint256' },
      { name: 'gasToken', type: 'address' },
      { name: 'refundReceiver', type: 'address' },
      { name: 'signatures', type: 'bytes' },
    ],
    outputs: [{ type: 'bool' }],
  },
] as const;

const SIM_ABI = [
  {
    type: 'function',
    name: 'run',
    stateMutability: 'nonpayable',
    inputs: [
      { name: 'safe', type: 'address' },
      { name: 'execData', type: 'bytes' },
      { name: 'tokens', type: 'address[]' },
    ],
    outputs: [{ type: 'bool' }, { type: 'bytes' }, { type: 'int256[]' }],
  },
] as const;

const GUARD_CONFIG_SELECTOR = '0x0e68ec95'; // config(address)
const GUARD_GENERATION_SELECTOR = '0x5a860eca'; // generation(address)
const NONCE_SELECTOR = '0xaffed0e0';
const LATEST_ROUND_SELECTOR = '0xfeaf968c';
const DECIMALS_SELECTOR = '0x313ce567';

export interface GuardState {
  /** The guard address in the Safe's guard slot. */
  installed: Address;
  cosigner: Address;
  exitDelay: number;
  disableAt: number;
  policyHash: Hex;
  generation: bigint;
}

export interface CollectInput {
  chainId: number;
  safe: Address;
  /** The CosignerGuard on this chain, if one is deployed. */
  guard: Address | null;
  policy: Policy;
  tx: SafeTx;
  effects: Effect[];
  /**
   * Transactions this Safe executed inside the outflow window, with the on-chain transaction that
   * executed each. Untrusted: the Safe's nonce says how many there must be, and each one is
   * checked against its receipt.
   */
  history: ExecutedTx[];
  /** Evidence that the Safe has paid an address before. Untrusted: checked against receipts. */
  priorPayments: PriorPayment[];
  providers: Provider[];
  minProviders?: number;
  fetchFn: (url: string, init: any) => Promise<any>;
}

export interface ExecutedTx {
  tx: SafeTx;
  executionTxHash: Hex;
}

export interface PriorPayment {
  recipient: Address;
  txHash: Hex;
  /** Needed only for native payments: the Safe transaction that `txHash` executed. */
  tx?: SafeTx;
}

export interface Collected {
  blockNumber: bigint;
  guard: GuardState;
  /** Facts for evaluate(). firstSeenAt and confirmations are filled in by the caller. */
  facts: Omit<Facts, 'firstSeenAt' | 'confirmations'>;
  /** Things that could not be established. Each one makes the co-signer refuse. */
  problems: string[];
}

/**
 * Reads everything the rules need from the chain, at one block, from every provider, and returns
 * it only where they agree. Two HTTP requests per provider.
 */
export async function collectFacts(input: CollectInput): Promise<Collected> {
  const { chainId, policy, tx, effects, providers, fetchFn } = input;
  const safe = lc(input.safe) as Address;
  const c = network(chainId);
  const min = input.minProviders ?? 2;
  const problems: string[] = [];

  const blockNumber = await commonBlock(fetchFn, providers, min);
  const at = toHex(blockNumber);
  const calls: RpcCall[] = [];
  const add = (call: RpcCall) => calls.push(call) - 1;
  const ethCall = (to: Address, data: Hex, overrides?: unknown): RpcCall => ({
    method: 'eth_call',
    params: overrides ? [{ to, data }, at, overrides] : [{ to, data }, at],
    normalize: normHex,
  });

  const iBlock = add({
    method: 'eth_getBlockByNumber',
    params: [at, false],
    normalize: (b) => ({ hash: normHex(b?.hash), timestamp: normHex(b?.timestamp) }),
  });
  const iNonce = add(ethCall(safe, NONCE_SELECTOR));
  const iGuardSlot = add({ method: 'eth_getStorageAt', params: [safe, GUARD_SLOT, at], normalize: normHex });
  const iGuardCfg = input.guard
    ? add(ethCall(lc(input.guard) as Address, (GUARD_CONFIG_SELECTOR + pad(safe).slice(2)) as Hex))
    : -1;
  const iGuardGen = input.guard
    ? add(ethCall(lc(input.guard) as Address, (GUARD_GENERATION_SELECTOR + pad(safe).slice(2)) as Hex))
    : -1;

  // Prices.
  const priced: { key: string; feed: Address; iRound: number; iDecimals: number }[] = [];
  const prices: Record<string, number> = {};
  const wantPrice = (key: string, p: Policy['native']['price']) => {
    if (p.kind === 'fixed') prices[key] = p.usd;
    else {
      priced.push({
        key,
        feed: p.feed,
        iRound: add(ethCall(lc(p.feed) as Address, LATEST_ROUND_SELECTOR)),
        iDecimals: add(ethCall(lc(p.feed) as Address, DECIMALS_SELECTOR)),
      });
    }
  };
  wantPrice('native', policy.native.price);
  for (const t of policy.tokens) wantPrice(lc(t.address), t.price);

  // Simulation: run the real execTransaction with the helper standing in for the owners.
  const tokenAddrs = policy.tokens.map((t) => lc(t.address) as Address);
  const execData = encodeFunctionData({
    abi: SAFE_ABI,
    functionName: 'execTransaction',
    args: [
      tx.to,
      tx.value,
      tx.data,
      tx.operation,
      tx.safeTxGas,
      tx.baseGas,
      tx.gasPrice,
      tx.gasToken,
      tx.refundReceiver,
      // A "pre-approved hash" signature from the helper: r = owner, s = 0, v = 1.
      `${pad(SIM_ADDRESS)}${'00'.repeat(32)}01` as Hex,
    ],
  });
  const one = pad('0x1');
  const iSim = add(
    ethCall(SIM_ADDRESS, encodeFunctionData({ abi: SIM_ABI, functionName: 'run', args: [safe, execData, tokenAddrs] }), {
      [SIM_ADDRESS]: { code: `0x${SIM_HELPER_CODE.replace(/^0x/, '')}` },
      [safe]: {
        stateDiff: {
          [pad('0x4')]: one, // threshold = 1
          [keccak256(encodeAbiParameters([{ type: 'address' }, { type: 'uint256' }], [SIM_ADDRESS, 2n]))]: one, // owner
          [GUARD_SLOT]: pad('0x0'), // no guard during simulation
        },
      },
    }),
  );

  // Outflow window. The Safe's nonce at the start of the window says exactly how many
  // transactions it has executed since, so the supplied history cannot leave one out.
  const windowHours = policy.rules.outflowLimit?.windowHours ?? 24;
  const windowBlocks = BigInt(Math.ceil((windowHours * 3600) / c.blockTime));
  const startBlock = blockNumber > windowBlocks ? blockNumber - windowBlocks : 0n;
  const iNonceThen = add({
    method: 'eth_call',
    params: [{ to: safe, data: NONCE_SELECTOR }, toHex(startBlock)],
    normalize: normHex,
  });

  const safeTopic = pad(lc(safe) as Hex);
  const receiptIndex = new Map<string, number>();
  const wantReceipt = (hash: Hex, cap: number) => {
    const k = lc(hash);
    if (receiptIndex.has(k) || receiptIndex.size >= cap) return;
    receiptIndex.set(
      k,
      add({
        method: 'eth_getTransactionReceipt',
        params: [hash],
        normalize: (rc) =>
          rc && {
            status: normHex(rc.status),
            blockNumber: normHex(rc.blockNumber),
            logs: (rc.logs ?? []).map((l: any) => ({
              address: lc(String(l.address ?? '')),
              topics: (l.topics ?? []).map((t: any) => lc(String(t ?? ''))),
              data: lc(String(l.data ?? '0x')),
            })),
          },
      }),
    );
  };
  // Prioritize the newest nonces first so stale history cannot crowd out transactions inside the window.
  const sortedHistory = [...input.history].sort((a, b) => (b.tx.nonce > a.tx.nonce ? 1 : b.tx.nonce < a.tx.nonce ? -1 : 0));
  for (const h of sortedHistory) wantReceipt(h.executionTxHash, MAX_RECEIPTS);

  // Has the Safe paid these addresses before?
  const allow = new Set(policy.allowlist.map((a) => lc(a.address)));
  const candidates = new Set<string>();
  for (const e of effects) {
    const who =
      e.kind === 'nativeTransfer' || e.kind === 'erc20Transfer'
        ? e.to
        : e.kind === 'erc20Approve'
          ? e.spender
          : e.kind === 'call'
            ? e.to
            : null;
    if (who && !allow.has(lc(who))) candidates.add(lc(who));
  }
  const priorPayments = input.priorPayments.filter((p) => candidates.has(lc(p.recipient)));
  for (const p of priorPayments) wantReceipt(p.txHash, MAX_RECEIPTS + MAX_PRIOR_RECEIPTS);

  const r = await quorumBatch(fetchFn, providers, calls, min);

  // ---- interpret
  const now = Number(BigInt((r[iBlock] as any).timestamp));
  const nonce = BigInt(r[iNonce] as string);

  const guard: GuardState = {
    installed: slotAddr(r[iGuardSlot] as string),
    cosigner: '0x0000000000000000000000000000000000000000',
    exitDelay: 0,
    disableAt: 0,
    policyHash: pad('0x0'),
    generation: 0n,
  };
  if (iGuardCfg >= 0 && (r[iGuardCfg] as string).length >= 2 + 64 * 4) {
    const [cfg] = decodeAbiParameters(
      [
        {
          type: 'tuple',
          components: [
            { name: 'cosigner', type: 'address' },
            { name: 'exitDelay', type: 'uint32' },
            { name: 'disableAt', type: 'uint64' },
            { name: 'policyHash', type: 'bytes32' },
          ],
        },
      ],
      r[iGuardCfg] as Hex,
    );
    guard.cosigner = lc(cfg.cosigner) as Address;
    guard.exitDelay = cfg.exitDelay;
    guard.disableAt = Number(cfg.disableAt);
    guard.policyHash = cfg.policyHash;
  }
  if (iGuardGen >= 0 && WORD_HEX.test(r[iGuardGen] as string)) {
    guard.generation = BigInt(r[iGuardGen] as string);
  }
  if (guard.cosigner !== '0x0000000000000000000000000000000000000000' && guard.generation === 0n) {
    problems.push('The guard generation could not be read.');
  }

  for (const p of priced) {
    try {
      const [, answer, , updatedAt] = decodeAbiParameters(
        [{ type: 'uint80' }, { type: 'int256' }, { type: 'uint256' }, { type: 'uint256' }, { type: 'uint80' }],
        r[p.iRound] as Hex,
      );
      const decimals = Number(BigInt(r[p.iDecimals] as string));
      if (!Number.isInteger(decimals) || decimals < 0 || decimals > 36) throw new Error('bad decimals');
      if (answer <= 0n) throw new Error('non-positive answer');
      if (updatedAt === 0n || now - Number(updatedAt) > MAX_PRICE_AGE) throw new Error('stale');
      const val = toUnits(answer, decimals);
      if (!Number.isFinite(val) || val <= 0) throw new Error('unusable answer');
      prices[p.key] = val;
    } catch (e) {
      problems.push(`No usable price from feed ${p.feed} (${(e as Error).message}).`);
    }
  }

  let sim: Facts['sim'] = null;
  try {
    const [ok, , deltas] = decodeAbiParameters(SIM_ABI[0].outputs, r[iSim] as Hex);
    const map: Record<string, string> = { native: deltas[0]!.toString() };
    tokenAddrs.forEach((t, i) => (map[lc(t)] = deltas[i + 1]!.toString()));
    sim = { ok, deltas: map };
  } catch {
    problems.push('The transaction could not be simulated.');
  }

  const tokenInfo = new Map(policy.tokens.map((t) => [lc(t.address), t]));
  const receipt = (hash: Hex) => {
    const i = receiptIndex.get(lc(hash));
    const rc = i === undefined ? null : (r[i] as any);
    if (!rc || rc.status !== '0x1' || BigInt(rc.blockNumber) > blockNumber) return null;
    return rc as { logs: { address: string; topics: string[]; data: string }[] };
  };
  /** The Safe transaction hashes a receipt shows this Safe executing, and whether each succeeded. */
  const executedIn = (rc: NonNullable<ReturnType<typeof receipt>>) => {
    const out = new Map<string, boolean>();
    for (const l of rc.logs) {
      if (l.address !== lc(safe)) continue;
      const success = l.topics[0] === EXECUTION_SUCCESS_TOPIC;
      if (!success && l.topics[0] !== EXECUTION_FAILURE_TOPIC) continue;
      // Safe 1.4.1 indexes the hash; 1.3.0 puts it first in the data.
      out.set(lc(l.topics.length > 1 ? l.topics[1]! : l.data.slice(0, 66)), success);
    }
    return out;
  };
  const transfers = (rc: NonNullable<ReturnType<typeof receipt>>, side: 1 | 2) =>
    rc.logs.filter(
      (l) =>
        tokenInfo.has(l.address) &&
        l.topics.length === 3 &&
        l.topics[0] === TRANSFER_TOPIC &&
        l.topics[side] === safeTopic &&
        WORD_HEX.test(l.data),
    );
  const paidTo = (rc: NonNullable<ReturnType<typeof receipt>>) => transfers(rc, 1);
  /** USD of the policy's tokens a receipt shows leaving the Safe (side 1) or arriving (side 2). */
  const tokenUsd = (rc: NonNullable<ReturnType<typeof receipt>>, side: 1 | 2) => {
    let usd = 0;
    for (const l of transfers(rc, side)) {
      const p = prices[l.address];
      if (p !== undefined) usd += toUnits(BigInt(l.data), tokenInfo.get(l.address)!.decimals) * p;
    }
    return usd;
  };
  /** USD of native value a receipt shows the Safe receiving. */
  const nativeInUsd = (rc: NonNullable<ReturnType<typeof receipt>>) => {
    let wei = 0n;
    for (const l of rc.logs) {
      if (l.address === lc(safe) && l.topics[0] === SAFE_RECEIVED_TOPIC && WORD_HEX.test(l.data)) wei += BigInt(l.data);
    }
    return prices.native === undefined ? 0 : toUnits(wei, 18) * prices.native;
  };

  // Outflow in the window: every transaction the Safe executed since the window opened.
  let outflowUsdInWindow = 0;
  const rawThen = r[iNonceThen] as string;
  const nonceThen = rawThen && rawThen.length > 2 ? BigInt(rawThen) : 0n;
  if (policy.rules.outflowLimit) {
    if (nonce > nonceThen && nonce - nonceThen > BigInt(MAX_RECEIPTS)) {
      problems.push(
        `The Safe executed ${nonce - nonceThen} transactions in the window (limit ${MAX_RECEIPTS}), so recent outflow cannot be confirmed.`,
      );
    } else {
      const byNonce = new Map(input.history.map((h) => [h.tx.nonce, h]));
      const counted = new Set<string>();
      for (let n = nonceThen; n < nonce; n++) {
        const h = byNonce.get(n);
        const rc = h && receipt(h.executionTxHash);
        const ok = h && rc ? executedIn(rc).get(lc(safeTxHash(chainId, safe, h.tx))) : undefined;
        if (!h || !rc || ok === undefined) {
          problems.push(`The Safe's transaction at nonce ${n} could not be confirmed, so recent outflow is unknown.`);
          continue;
        }
        if (!ok) continue; // executed and failed: nothing moved
        // Counted by the same sum as the transaction being judged, with the receipt standing in
        // for the simulation. So an allowance granted earlier in the window still counts against
        // the limit, and a swap counts for what it put at risk, not for everything that passed
        // through it. Only a swap is set against what arrived: a deposit that happens to land in
        // the same transaction never erases a payment.
        const declared = declaredOutflow(policy, decodeEffects(h.tx, { safe, guard: input.guard }), prices);
        const nativePrice = prices.native ?? 0;
        const nativeOutUsd = toUnits(declared.nativeWei, 18) * nativePrice;
        // One on-chain transaction can execute several of the Safe's. Its logs are counted once.
        const first = !counted.has(lc(h.executionTxHash));
        counted.add(lc(h.executionTxHash));
        const seen = first
          ? { out: tokenUsd(rc, 1) + nativeOutUsd, in: tokenUsd(rc, 2) + nativeInUsd(rc) }
          : { out: nativeOutUsd, in: 0 };
        outflowUsdInWindow += outflowOf(policy, declared, nativePrice, seen);
      }
    }
  }

  // Known recipients: each claim needs a receipt showing the Safe itself executed a transaction
  // that actually paid a non-zero amount to that address.
  const hasSafeExecution = (rc: NonNullable<ReturnType<typeof receipt>>) =>
    rc.logs.some((l) => l.address === safe && l.topics[0] === EXECUTION_SUCCESS_TOPIC);
  const known = new Set<string>();
  for (const p of priorPayments) {
    const rc = receipt(p.txHash);
    if (!rc) continue;
    const who = lc(p.recipient);
    if (
      hasSafeExecution(rc) &&
      paidTo(rc).some((l) => BigInt(l.data) > 0n && `0x${l.topics[2]!.slice(26)}` === who)
    ) {
      known.add(who);
    } else if (p.tx && executedIn(rc).get(lc(safeTxHash(chainId, safe, p.tx))) === true) {
      const paid = decodeEffects(p.tx, { safe, guard: input.guard }).some(
        (e) => e.kind === 'nativeTransfer' && e.amount > 0n && lc(e.to) === who,
      );
      if (paid) known.add(who);
    }
  }
  const knownRecipients = [...known];

  return {
    blockNumber,
    guard,
    facts: { now, nonce, prices, knownRecipients, outflowUsdInWindow, sim },
    problems,
  };
}
