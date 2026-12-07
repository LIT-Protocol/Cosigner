// The co-signer. This file is bundled into the Lit Action that runs inside the enclave.
//
// The action's key is derived from the hash of its code, and the code is stamped with one Safe's
// address, so each Safe has its own co-signer key and nobody, including Lit, can make that key sign
// anything this file does not allow.
import { recoverTypedDataAddress } from 'viem';
import { privateKeyToAccount } from 'viem/accounts';
import { collectFacts } from '../facts/collect.js';
import { providersFor, type RpcKeys } from '../facts/rpc.js';
import { policyHash, txFromJson } from '../policy/canonical.js';
import { decodeEffects } from '../policy/decode.js';
import { declaredOutflow, evaluate } from '../policy/evaluate.js';
import { validatePolicy } from '../policy/validate.js';
import type { Address, Hex, Policy, Reason, SafeTxJson, Verdict } from '../policy/types.js';
import {
  APPROVAL_TYPES,
  FIRST_SEEN_TYPES,
  VERDICT_TYPES,
  guardDomain,
  receiptDomain,
  safeTxHash,
} from '../safe/hash.js';

/**
 * How long an approval stays good, in seconds. It is a judgement of the chain as it stood, so it
 * does not keep: a swap is only as fair as the market it was simulated in, and an hour is long
 * enough to execute one. Anything else has a day. The same transaction can be approved again.
 */
const APPROVAL_SECONDS = 24 * 3600;
const SWAP_APPROVAL_SECONDS = 3600;

declare const Lit: { Actions: { getLitActionPrivateKey(): Promise<string> } };

/** Stamped into the code, and therefore into the key. */
export interface ActionConfig {
  chainId: number;
  safe: Address;
  /** The CosignerGuard on this chain. Null until one is deployed: the action then only reports. */
  guard: Address | null;
}

export interface ActionParams {
  /** "address" returns only this co-signer's address. Default: evaluate `tx`. */
  op?: 'address' | 'evaluate';
  tx: SafeTxJson;
  policy: Policy;
  /** Transactions this Safe executed inside the outflow window. Checked against receipts. */
  history?: { tx: SafeTxJson; executionTxHash: Hex }[];
  /** Evidence that the Safe has paid an address before. Checked against receipts. */
  priorPayments?: { recipient: Address; txHash: Hex; tx?: SafeTxJson }[];
  /** A receipt this action issued earlier, recording when it first saw the transaction. */
  firstSeen?: { seenAt: number; signature: Hex } | null;
  rpc: RpcKeys;
  /** Development only: accept a single RPC provider. Approvals are never issued in this mode. */
  allowSingleProvider?: boolean;
}

export interface ActionResult {
  cosigner: Address;
  chainId: number;
  safe: Address;
  safeTxHash: Hex;
  policyHash: Hex;
  blockNumber: string;
  /** True when this key's approval is required on-chain for this Safe. */
  enforcing: boolean;
  verdict: Verdict;
  effects: unknown[];
  /** Present only when the decision is "sign" and the guard names this key as co-signer. */
  approval: { signature: Hex; validUntil: number } | null;
  /** Issued the first time a held transaction is seen. Pass it back on later calls. */
  firstSeen: { seenAt: number; signature: Hex } | null;
  /** The enclave's signature over the verdict, so a report can be shown to be genuine. */
  verdictSignature: Hex;
}

export async function run(config: ActionConfig, params: ActionParams): Promise<ActionResult> {
  const account = privateKeyToAccount((await Lit.Actions.getLitActionPrivateKey()) as Hex);
  const me = account.address.toLowerCase() as Address;
  const { chainId, safe } = config;

  if (params.op === 'address') return { cosigner: me, chainId, safe } as ActionResult;

  const policy = validatePolicy(params.policy, chainId, safe);
  const tx = txFromJson(params.tx);
  const hash = safeTxHash(chainId, safe, tx);
  const pHash = policyHash(policy);
  const effects = decodeEffects(tx, { safe, guard: config.guard });

  const single = params.allowSingleProvider === true;
  const collected = await collectFacts({
    chainId,
    safe,
    guard: config.guard,
    policy,
    tx,
    effects,
    history: (params.history ?? []).map((h) => ({ tx: txFromJson(h.tx), executionTxHash: h.executionTxHash })),
    priorPayments: (params.priorPayments ?? []).map((p) => ({
      recipient: p.recipient,
      txHash: p.txHash,
      tx: p.tx ? txFromJson(p.tx) : undefined,
    })),
    providers: providersFor(chainId, params.rpc),
    minProviders: single ? 1 : 2,
    fetchFn: (url, init) => fetch(url, init),
  });
  const { guard, facts, problems } = collected;

  // Is this key the co-signer of record for the Safe?
  const bound = config.guard !== null && guard.cosigner === me;
  const installed = config.guard !== null && guard.installed.toLowerCase() === config.guard.toLowerCase();
  const exited = guard.disableAt !== 0 && facts.now >= guard.disableAt;
  const enforcing = bound && installed && !exited;

  // A hold starts when the enclave first sees the transaction, by its own signed record.
  let firstSeenAt: number | null = null;
  const rDomain = receiptDomain(chainId, safe);
  if (params.firstSeen) {
    if (!Number.isSafeInteger(params.firstSeen.seenAt) || params.firstSeen.seenAt < 0) {
      throw new Error('first-seen receipt has an invalid timestamp');
    }
    const signer = await recoverTypedDataAddress({
      domain: rDomain,
      types: FIRST_SEEN_TYPES,
      primaryType: 'FirstSeen',
      message: { safeTxHash: hash, seenAt: BigInt(params.firstSeen.seenAt) },
      signature: params.firstSeen.signature,
    });
    if (signer.toLowerCase() !== me) throw new Error('first-seen receipt was not issued by this co-signer');
    if (params.firstSeen.seenAt > facts.now) throw new Error('first-seen receipt is from the future');
    firstSeenAt = params.firstSeen.seenAt;
  }

  const verdict = evaluate(policy, tx, effects, { ...facts, firstSeenAt, confirmations: 0 });

  const extra: Reason[] = problems.map((message) => ({ rule: 'facts', level: 'refuse', message }));
  if (bound && guard.policyHash.toLowerCase() !== pHash) {
    extra.push({
      rule: 'policy',
      level: 'refuse',
      message: 'The policy supplied is not the one this Safe registered on-chain.',
    });
  }
  if (extra.length) {
    verdict.reasons.unshift(...extra);
    verdict.decision = 'refuse';
    verdict.holdUntil = null;
  }

  let firstSeen: ActionResult['firstSeen'] = params.firstSeen ?? null;
  if (verdict.decision === 'hold' && !firstSeen && !single && tx.nonce === facts.nonce) {
    firstSeen = {
      seenAt: facts.now,
      signature: await account.signTypedData({
        domain: rDomain,
        types: FIRST_SEEN_TYPES,
        primaryType: 'FirstSeen',
        message: { safeTxHash: hash, seenAt: BigInt(facts.now) },
      }),
    };
  }

  let approval: ActionResult['approval'] = null;
  if (verdict.decision === 'sign' && bound && !exited && !single && config.guard) {
    const isSwap = declaredOutflow(policy, effects, facts.prices).isSwap;
    const validUntil = facts.now + (isSwap ? SWAP_APPROVAL_SECONDS : APPROVAL_SECONDS);
    approval = {
      validUntil,
      signature: await account.signTypedData({
        domain: guardDomain(chainId, config.guard),
        types: APPROVAL_TYPES,
        primaryType: 'Approval',
        message: { safe, safeTxHash: hash, validUntil: BigInt(validUntil), generation: guard.generation },
      }),
    };
  }

  const verdictSignature = await account.signTypedData({
    domain: rDomain,
    types: VERDICT_TYPES,
    primaryType: 'Verdict',
    message: {
      safeTxHash: hash,
      decision: verdict.decision,
      policyHash: pHash,
      blockNumber: collected.blockNumber,
      enforcing,
    },
  });

  return {
    cosigner: me,
    chainId,
    safe,
    safeTxHash: hash,
    policyHash: pHash,
    blockNumber: collected.blockNumber.toString(),
    enforcing,
    verdict,
    effects: effects.map((e) =>
      Object.fromEntries(Object.entries(e).map(([k, v]) => [k, typeof v === 'bigint' ? v.toString() : v])),
    ),
    approval,
    firstSeen,
    verdictSignature,
  };
}
