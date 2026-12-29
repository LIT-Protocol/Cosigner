// Client for the Safe Transaction Service, where owners propose and sign transactions off-chain.
// Nothing it returns is trusted: the co-signer recomputes every hash and reads state from chain.
import { getAddress } from 'viem';
import { chain } from '../chains.js';
import type { Address, Hex, SafeTxJson } from '../policy/types.js';

const ZERO = '0x0000000000000000000000000000000000000000' as Address;

export interface SafeInfo {
  address: Address;
  nonce: number;
  threshold: number;
  owners: Address[];
  masterCopy: Address;
  modules: Address[];
  fallbackHandler: Address;
  guard: Address;
  version: string | null;
}

export interface ProposedTx {
  safeTxHash: Hex;
  tx: SafeTxJson;
  confirmations: { owner: Address; submissionDate: string }[];
  confirmationsRequired: number;
  submissionDate: string;
  executionDate: string | null;
  /** The on-chain transaction that executed it, once executed. */
  transactionHash: Hex | null;
  isExecuted: boolean;
  isSuccessful: boolean | null;
  proposer: Address | null;
  origin: string | null;
}

export interface SafeQuota {
  limit: number;
  remaining: number;
  resetsAt: number;
}

export class SafeService {
  quota: SafeQuota | null = null;
  onQuotaWarning?: (quota: SafeQuota) => void;
  private warningLevel = 0;

  private recordQuota(headers: Headers) {
    const values = ['limit', 'remaining', 'reset'].map((key) => headers.get('x-ratelimit-' + key));
    if (!values.every((value) => value !== null && /^\d+$/.test(value))) return;
    const [limit, remaining, seconds] = values.map(Number) as [number, number, number];
    if (!limit || remaining > limit) return;
    const now = Date.now();
    if (!this.quota || now >= this.quota.resetsAt || limit !== this.quota.limit) this.warningLevel = 0;
    this.quota = { limit, remaining, resetsAt: now + seconds * 1000 };
    const level = remaining === 0 ? 100 : remaining <= limit * 0.05 ? 95 : remaining <= limit * 0.2 ? 80 : 0;
    if (level > this.warningLevel) {
      this.warningLevel = level;
      this.onQuotaWarning?.(this.quota);
    }
  }

  /** Requests made since start, to watch the monthly quota. */
  requests = 0;
  constructor(
    private apiKey: string | undefined,
    private base = 'https://api.safe.global/tx-service',
  ) {}

  private async get(chainId: number, path: string): Promise<any> {
    if (this.quota?.remaining === 0 && Date.now() < this.quota.resetsAt) {
      throw new Error('Safe API monthly quota exhausted until ' + new Date(this.quota.resetsAt).toISOString());
    }
    const url = `${this.base}/${chain(chainId).safeSlug}/api${path}`;
    this.requests++;
    const res = await fetch(url, {
      headers: this.apiKey ? { authorization: `Bearer ${this.apiKey}` } : {},
      signal: AbortSignal.timeout(20_000),
    });
    this.recordQuota(res.headers);
    if (res.status === 404) return null;
    if (!res.ok) throw new Error(`Safe service ${res.status} for ${path}: ${(await res.text()).slice(0, 200)}`);
    return res.json();
  }

  async info(chainId: number, safe: Address): Promise<SafeInfo | null> {
    const j = await this.get(chainId, `/v1/safes/${getAddress(safe)}/`);
    if (!j) return null;
    return { ...j, nonce: Number(j.nonce), version: j.version ?? null };
  }

  /** Proposed, not yet executed transactions from `nonce` up. */
  async pending(chainId: number, safe: Address, nonce: number, limit = 20): Promise<ProposedTx[]> {
    const j = await this.get(
      chainId,
      `/v2/safes/${getAddress(safe)}/multisig-transactions/?executed=false&nonce__gte=${nonce}&ordering=nonce&limit=${limit}`,
    );
    return (j?.results ?? []).map(toProposed);
  }

  /** Transactions executed at or after `since`. */
  async executedSince(chainId: number, safe: Address, since: Date, limit = 100): Promise<ProposedTx[]> {
    const j = await this.get(
      chainId,
      `/v2/safes/${getAddress(safe)}/multisig-transactions/?executed=true&execution_date__gte=${encodeURIComponent(since.toISOString())}&limit=${limit}`,
    );
    return (j?.results ?? []).map(toProposed);
  }

  /** The most recent executed transactions, newest first. */
  async recentExecuted(chainId: number, safe: Address, limit = 100): Promise<ProposedTx[]> {
    const j = await this.get(chainId, `/v2/safes/${getAddress(safe)}/multisig-transactions/?executed=true&ordering=-nonce&limit=${limit}`);
    return (j?.results ?? []).map(toProposed);
  }

  /**
   * Finds one earlier payment from the Safe to `recipient`, as evidence the co-signer can check
   * against the chain. Null if the service knows of none.
   */
  async priorPayment(
    chainId: number,
    safe: Address,
    recipient: Address,
  ): Promise<{ recipient: Address; txHash: Hex; tx?: SafeTxJson } | null> {
    const j = await this.get(chainId, `/v1/safes/${getAddress(safe)}/transfers/?to=${getAddress(recipient)}&limit=10`);
    const out = (j?.results ?? []).filter((t: any) => t.from?.toLowerCase() === safe.toLowerCase() && t.transactionHash);
    const erc20 = out.find((t: any) => {
      if (t.type !== 'ERC20_TRANSFER' || !t.value) return false;
      try {
        return BigInt(t.value) > 0n;
      } catch {
        return false;
      }
    });
    if (erc20) return { recipient, txHash: erc20.transactionHash };
    const ether = out.find((t: any) => t.type === 'ETHER_TRANSFER');
    if (!ether) return null;
    const m = await this.get(
      chainId,
      `/v2/safes/${getAddress(safe)}/multisig-transactions/?transaction_hash=${ether.transactionHash}&limit=1`,
    );
    const tx = m?.results?.[0];
    return tx ? { recipient, txHash: ether.transactionHash, tx: toProposed(tx).tx } : null;
  }
}

function toProposed(r: any): ProposedTx {
  return {
    safeTxHash: r.safeTxHash,
    tx: {
      to: r.to,
      value: String(r.value ?? '0'),
      data: (r.data ?? '0x') as Hex,
      operation: r.operation,
      safeTxGas: String(r.safeTxGas ?? '0'),
      baseGas: String(r.baseGas ?? '0'),
      gasPrice: String(r.gasPrice ?? '0'),
      gasToken: r.gasToken ?? ZERO,
      refundReceiver: r.refundReceiver ?? ZERO,
      nonce: String(r.nonce),
    },
    confirmations: (r.confirmations ?? []).map((c: any) => ({ owner: c.owner, submissionDate: c.submissionDate })),
    confirmationsRequired: r.confirmationsRequired ?? 0,
    submissionDate: r.submissionDate,
    executionDate: r.executionDate ?? null,
    transactionHash: r.transactionHash ?? null,
    isExecuted: !!r.isExecuted,
    isSuccessful: r.isSuccessful ?? null,
    proposer: r.proposer ?? null,
    origin: r.origin ?? null,
  };
}
