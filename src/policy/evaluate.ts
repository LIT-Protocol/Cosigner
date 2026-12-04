import type { Effect, Facts, Policy, Reason, SafeTx, Verdict } from './types.js';

const lc = (a: string) => a.toLowerCase();
const HOUR = 3600;
/** Approvals at or above this are treated as unlimited. */
const UNLIMITED = 1n << 128n;

export function formatUsd(n: number): string {
  // Whole dollars for real amounts; cents only where rounding would hide the difference.
  const digits = Math.abs(n) < 100 ? 2 : 0;
  return `$${n.toLocaleString('en-US', { minimumFractionDigits: digits, maximumFractionDigits: digits })}`;
}

export function toUnits(amount: bigint, decimals: number): number {
  const neg = amount < 0n;
  const abs = neg ? -amount : amount;
  const base = 10n ** BigInt(decimals);
  const n = Number(abs / base) + Number(abs % base) / Number(base);
  return neg ? -n : n;
}

/**
 * Decides whether the co-signer should sign. Pure: the same policy, transaction, effects and facts
 * always give the same verdict, whether this runs in the enclave, the dashboard or a test.
 */
export function evaluate(policy: Policy, tx: SafeTx, effects: Effect[], facts: Facts): Verdict {
  const reasons: Reason[] = [];
  const refuse = (rule: Reason['rule'], message: string) => reasons.push({ rule, level: 'refuse', message });
  const hold = (rule: Reason['rule'], message: string) => reasons.push({ rule, level: 'hold', message });
  const ok = (rule: Reason['rule'], message: string) => reasons.push({ rule, level: 'ok', message });
  const warn = (rule: Reason['rule'], message: string) => reasons.push({ rule, level: 'warn', message });
  let holdUntil: number | null = null;
  const firstSeen = facts.firstSeenAt ?? facts.now;
  const timedHold = (rule: Reason['rule'], hours: number, what: string) => {
    const until = firstSeen + hours * HOUR;
    if (facts.now >= until) {
      ok(rule, `${what} The ${hours}-hour wait has passed.`);
      return;
    }
    holdUntil = Math.max(holdUntil ?? 0, until);
    hold(rule, `${what} It can be signed ${hours} hours after it was first seen.`);
  };

  // Only the transaction at the front of the queue is ever signed. That is what lets limits be
  // computed from the chain alone: nothing else can execute between this decision and its use.
  if (tx.nonce < facts.nonce) {
    refuse('nonce', `Nonce ${tx.nonce} has already been used. The Safe is at ${facts.nonce}.`);
    return { decision: 'refuse', reasons, holdUntil: null, outflowUsd: 0 };
  }
  if (tx.nonce > facts.nonce) {
    hold('nonce', `Queued behind nonce ${facts.nonce}. It is checked when it reaches the front.`);
    return { decision: 'hold', reasons, holdUntil: null, outflowUsd: 0 };
  }

  if (tx.gasPrice !== 0n) {
    refuse('gasRefund', 'The transaction pays a gas refund out of the Safe. Refunds are not supported.');
  }

  const tokens = new Map(policy.tokens.map((t) => [lc(t.address), t]));
  const allow = new Map(policy.allowlist.map((a) => [lc(a.address), a]));
  const history = new Set(facts.knownRecipients.map(lc));
  // Valid MultiSendCallOnly batches are unpacked by decodeEffects; an opaque DELEGATECALL to
  // MultiSendCallOnly means the payload could not be decoded and must not be waved through.
  const delegateOk = new Set(policy.delegatecallTargets.map(lc));
  const label = (addr: string) => {
    const a = allow.get(lc(addr));
    return a ? `${a.label} (${short(addr)})` : short(addr);
  };

  // ---- DELEGATECALL
  for (const e of effects) {
    if (e.kind !== 'delegatecall') continue;
    if (delegateOk.has(lc(e.to))) {
      ok('delegatecall', `DELEGATECALL to ${label(e.to)}, which is on your list.`);
    } else if (policy.rules.blockUnknownDelegatecall) {
      refuse(
        'delegatecall',
        `DELEGATECALL to ${short(e.to)}, which is not on your list. Code run this way can rewrite the Safe itself.`,
      );
    } else {
      warn('delegatecall', `DELEGATECALL to ${short(e.to)}. No rule covers it.`);
    }
  }

  // ---- changes to who controls the Safe
  for (const e of effects) {
    if (e.kind !== 'authority') continue;
    if (e.exempt) {
      ok('authorityDelay', `${e.action} is never delayed.`);
    } else if (policy.rules.authorityDelay) {
      timedHold('authorityDelay', policy.rules.authorityDelay.hours, `${e.action} changes who controls the Safe.`);
    } else {
      warn('authorityDelay', `${e.action} changes who controls the Safe. No rule delays it.`);
    }
  }

  // ---- who gets paid, approved or called
  const counterparties = new Map<string, string>();
  for (const e of effects) {
    if (e.kind === 'nativeTransfer' || e.kind === 'erc20Transfer') counterparties.set(lc(e.to), 'Payment to');
    else if (e.kind === 'erc20Approve') counterparties.set(lc(e.spender), 'Token approval for');
    else if (e.kind === 'call') counterparties.set(lc(e.to), 'Call to');
  }
  for (const [addr, what] of counterparties) {
    if (allow.has(addr)) {
      ok('allowlist', `${label(addr)} is on your list.`);
    } else if (history.has(addr)) {
      ok('newRecipientDelay', `The Safe has paid ${short(addr)} before.`);
    } else if (policy.rules.newRecipientDelay) {
      timedHold('newRecipientDelay', policy.rules.newRecipientDelay.hours, `${what} ${short(addr)}, a new address.`);
    } else {
      warn('newRecipientDelay', `${what} ${short(addr)}, a new address. No rule covers it.`);
    }
  }

  // ---- value leaving the Safe
  const priced = policy.rules.outflowLimit !== null || policy.rules.confirmAbove !== null;
  const swapTargets = new Set<string>();
  for (const e of effects) {
    if (e.kind === 'call' && allow.get(lc(e.to))?.role === 'swap') swapTargets.add(lc(e.to));
  }
  const isSwap = swapTargets.size > 0;
  let transferOut = 0;
  let approvalOut = 0;
  let nativeOut = 0n;
  let nativeSwapValue = 0n;
  for (const e of effects) {
    if (e.kind === 'call' && swapTargets.has(lc(e.to))) nativeSwapValue += e.value;
    if (e.kind === 'nativeTransfer') {
      const p = facts.prices.native;
      if (p === undefined) {
        if (priced) refuse('outflowLimit', `No price for ${policy.native.symbol}, so the amount cannot be checked.`);
      } else nativeOut += e.amount;
    } else if (e.kind === 'erc20Transfer' || e.kind === 'erc20Approve') {
      if (e.kind === 'erc20Approve') {
        const spender = lc(e.spender);
        const role = allow.get(spender)?.role;
        // Approvals to payment recipients still represent spendable outflow; only swap targets (in
        // a swap batch) or allowlisted contracts/swaps (outside a swap batch) are exempt.
        if (isSwap ? swapTargets.has(spender) : role === 'contract' || role === 'swap') continue;
      }
      if (e.kind === 'erc20Approve' && e.amount === 0n) continue;
      const t = tokens.get(lc(e.token));
      const p = facts.prices[lc(e.token)];
      if (!t || p === undefined) {
        if (priced) {
          refuse('outflowLimit', `Token ${short(e.token)} is not in your policy, so the amount cannot be checked.`);
        }
        continue;
      }
      if (e.kind === 'erc20Approve' && e.amount >= UNLIMITED) {
        refuse('outflowLimit', `Unlimited ${t.symbol} approval for ${short(e.spender)} exceeds the spending policy.`);
        continue;
      }
      const usd = toUnits(e.amount, t.decimals) * p;
      if (e.kind === 'erc20Approve') approvalOut += usd;
      else transferOut += usd;
    }
  }

  // What the simulation saw leave and arrive, for the assets the policy can price.
  let simOut = 0;
  let simIn = 0;
  if (facts.sim) {
    for (const [asset, raw] of Object.entries(facts.sim.deltas)) {
      const p = facts.prices[asset];
      if (p === undefined) continue;
      const decimals = asset === 'native' ? 18 : (tokens.get(asset)?.decimals ?? 18);
      const usd = toUnits(BigInt(raw), decimals) * p;
      if (usd < 0) simOut += -usd;
      else simIn += usd;
    }
    if (!facts.sim.ok) refuse('simulation', 'The transaction would fail if executed now.');
  }

  // The decoder also emits a transfer for native value attached to a router call.
  // All other explicit payments remain a floor on the simulated balance loss, and new approvals
  // always stack on top because they represent additional pullable value after execution.
  const nativePrice = facts.prices.native ?? 0;
  const nativePayments = toUnits(nativeOut > nativeSwapValue ? nativeOut - nativeSwapValue : 0n, 18) * nativePrice;
  const outflowUsd = isSwap && facts.sim
    ? approvalOut + Math.max(0, transferOut + nativePayments, simOut - simIn)
    : approvalOut + Math.max(transferOut + toUnits(nativeOut, 18) * nativePrice, simOut);

  if (isSwap && policy.rules.swapReturns) {
    const pct = policy.rules.swapReturns.minReturnPct;
    if (!facts.sim) {
      refuse('swapReturns', 'The swap could not be simulated, so its proceeds cannot be checked.');
    } else if (simOut > 0 && simIn < (simOut * pct) / 100) {
      refuse(
        'swapReturns',
        `The swap takes ${formatUsd(simOut)} and returns ${formatUsd(simIn)} to this Safe. Your rule requires ${pct}% back.`,
      );
    } else if (simOut > 0) {
      ok('swapReturns', `The swap returns ${formatUsd(simIn)} of ${formatUsd(simOut)} to this Safe.`);
    }
  }

  if (policy.rules.outflowLimit) {
    const { usd, windowHours } = policy.rules.outflowLimit;
    const total = facts.outflowUsdInWindow + outflowUsd;
    if (total > usd) {
      refuse(
        'outflowLimit',
        `${windowHours}-hour outflow would be ${formatUsd(total)}, over your ${formatUsd(usd)} limit.`,
      );
    } else if (outflowUsd > 0) {
      ok('outflowLimit', `${windowHours}-hour outflow would be ${formatUsd(total)} of ${formatUsd(usd)}.`);
    }
  }

  if (policy.rules.confirmAbove && outflowUsd > policy.rules.confirmAbove.usd) {
    const { usd, confirmations } = policy.rules.confirmAbove;
    if (facts.confirmations >= confirmations) {
      ok('confirmAbove', `Above ${formatUsd(usd)}, and ${facts.confirmations} owners confirmed by passkey.`);
    } else {
      hold(
        'confirmAbove',
        `Above ${formatUsd(usd)}. Waiting for passkey confirmation from ${confirmations} owners (${facts.confirmations} so far).`,
      );
    }
  }

  const decision = reasons.some((r) => r.level === 'refuse')
    ? 'refuse'
    : reasons.some((r) => r.level === 'hold')
      ? 'hold'
      : 'sign';
  return { decision, reasons, holdUntil: decision === 'hold' ? holdUntil : null, outflowUsd };
}

function short(addr: string): string {
  return `${addr.slice(0, 6)}…${addr.slice(-4)}`;
}
