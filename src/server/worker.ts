// Watches enrolled Safes for proposed transactions and asks the co-signer about each one.
// Nothing here is trusted by the co-signer: this process only fetches, forwards and records.
import type { ActionParams, ActionResult } from '../action/main.js';
import type { Runner } from '../action/runner.js';
import { chain } from '../chains.js';
import type { RpcKeys } from '../facts/rpc.js';
import { providersFor } from '../facts/rpc.js';
import { txFromJson } from '../policy/canonical.js';
import { decodeEffects } from '../policy/decode.js';
import type { Address, Hex, Policy, SafeTxJson } from '../policy/types.js';
import { safeTxHash } from '../safe/hash.js';
import type { SafeService } from '../safe/sts.js';
import type { Db } from './db.js';

export interface SafeRow {
  id: number;
  chain_id: number;
  address: Address;
  label: string | null;
  policy: Policy;
  policy_hash: Hex;
  cosigner: Address;
}

interface TxRow {
  id: number;
  safe_tx_hash: Hex;
  nonce: number;
  tx: SafeTxJson;
  decision: string | null;
  result: ActionResult | null;
  first_seen: ActionResult['firstSeen'];
  policy_hash: string | null;
  evaluated_at: Date | null;
  eval_error: string | null;
}

export interface WorkerConfig {
  rpc: RpcKeys;
  /** CosignerGuard address per chain, where deployed. */
  guards: Record<number, Address | null>;
  /** How often a held or refused transaction is looked at again. */
  recheckSeconds: number;
}

const MINUTE = 60_000;

export class Worker {
  private priorCache = new Map<string, { at: number; value: Awaited<ReturnType<SafeService['priorPayment']>> }>();
  private busy = new Set<number>();

  constructor(
    private db: Db,
    private sts: SafeService,
    private runner: Runner,
    private cfg: WorkerConfig,
  ) {}

  guardFor(chainId: number): Address | null {
    return this.cfg.guards[chainId] ?? null;
  }

  async pollAll(): Promise<void> {
    const { rows } = await this.db.query<SafeRow>('select * from safes order by id');
    for (const safe of rows) await this.pollSafe(safe);
  }

  async pollSafe(safe: SafeRow): Promise<void> {
    if (this.busy.has(safe.id)) return;
    this.busy.add(safe.id);
    try {
      await this.poll(safe);
      await this.db.query('update safes set polled_at = now(), poll_error = null where id = $1', [safe.id]);
    } catch (e) {
      console.error(`poll ${safe.address} failed:`, (e as Error).message);
      await this.db.query('update safes set polled_at = now(), poll_error = $2 where id = $1', [
        safe.id,
        (e as Error).message.slice(0, 500),
      ]);
    } finally {
      this.busy.delete(safe.id);
    }
  }

  /** The Safe's nonce, read from chain so the Safe service is asked only for what is queued. */
  private async nonce(safe: SafeRow): Promise<number> {
    const p = providersFor(safe.chain_id, this.cfg.rpc)[0];
    if (!p) throw new Error('no RPC provider configured');
    const res = await fetch(p.url, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'eth_call', params: [{ to: safe.address, data: '0xaffed0e0' }, 'latest'] }),
    });
    const j: any = await res.json();
    if (!j.result) throw new Error(`could not read nonce: ${JSON.stringify(j).slice(0, 200)}`);
    return Number(BigInt(j.result));
  }

  private async poll(safe: SafeRow): Promise<void> {
    const nonce = await this.nonce(safe);
    const pending = await this.sts.pending(safe.chain_id, safe.address, nonce, 30);

    const live = new Set<string>();
    for (const p of pending) {
      // Record only proposals whose fields really hash to what the service says.
      if (safeTxHash(safe.chain_id, safe.address, txFromJson(p.tx)) !== p.safeTxHash.toLowerCase()) continue;
      live.add(p.safeTxHash.toLowerCase());
      await this.db.query(
        `insert into transactions (safe_id, safe_tx_hash, nonce, tx, proposed_at, confirmations)
         values ($1, $2, $3, $4, $5, $6)
         on conflict (safe_id, safe_tx_hash) do update set confirmations = excluded.confirmations`,
        [safe.id, p.safeTxHash.toLowerCase(), Number(p.tx.nonce), p.tx, p.submissionDate, p.confirmations.length],
      );
    }

    // Settle rows that are no longer queued.
    const { rows: queued } = await this.db.query<TxRow & { created_at: Date }>(
      `select * from transactions where safe_id = $1 and status = 'queued' order by nonce`,
      [safe.id],
    );
    const passed = queued.filter((t) => t.nonce < nonce);
    if (passed.length) {
      const since = new Date(Math.min(...passed.map((t) => t.created_at.getTime())) - 60 * MINUTE);
      const done = await this.sts.executedSince(safe.chain_id, safe.address, since, 100);
      const byHash = new Map(done.map((d) => [d.safeTxHash.toLowerCase(), d]));
      for (const t of passed) {
        const d = byHash.get(t.safe_tx_hash);
        await this.db.query('update transactions set status = $2, execution_tx = $3 where id = $1', [
          t.id,
          d ? 'executed' : 'dropped',
          d?.transactionHash ?? null,
        ]);
      }
    }
    for (const t of queued) {
      if (t.nonce >= nonce && !live.has(t.safe_tx_hash)) {
        await this.db.query(`update transactions set status = 'dropped' where id = $1`, [t.id]);
      }
    }

    const front = queued.filter((t) => t.nonce === nonce && live.has(t.safe_tx_hash));
    const due = front.filter((t) => this.isDue(t, safe));
    if (!due.length) return;

    const windowHours = safe.policy.rules.outflowLimit?.windowHours ?? 24;
    const history = (await this.sts.executedSince(safe.chain_id, safe.address, new Date(Date.now() - (windowHours + 2) * 60 * MINUTE)))
      .filter((p) => p.transactionHash)
      .map((p) => ({ tx: p.tx, executionTxHash: p.transactionHash! }));

    for (const t of due) await this.evaluate(safe, t, history);
  }

  private isDue(t: TxRow, safe: SafeRow): boolean {
    if (!t.evaluated_at) return true;
    if (t.policy_hash !== safe.policy_hash) return true;
    const age = Date.now() - t.evaluated_at.getTime();
    if (t.eval_error) return age > MINUTE;
    if (t.decision === 'sign') return false;
    const until = t.result?.verdict.holdUntil;
    if (t.decision === 'hold' && until && until * 1000 <= Date.now() && age > MINUTE) return true;
    return age > this.cfg.recheckSeconds * 1000;
  }

  private async priorPayments(safe: SafeRow, tx: SafeTxJson): Promise<NonNullable<ActionParams['priorPayments']>> {
    const allow = new Set(safe.policy.allowlist.map((a) => a.address.toLowerCase()));
    const who = new Set<string>();
    for (const e of decodeEffects(txFromJson(tx), { safe: safe.address, guard: this.guardFor(safe.chain_id) })) {
      const a = e.kind === 'nativeTransfer' || e.kind === 'erc20Transfer' ? e.to : e.kind === 'erc20Approve' ? e.spender : e.kind === 'call' ? e.to : null;
      if (a && !allow.has(a.toLowerCase())) who.add(a.toLowerCase());
    }
    const out: NonNullable<ActionParams['priorPayments']> = [];
    for (const recipient of [...who].slice(0, 10)) {
      const key = `${safe.chain_id}:${safe.address}:${recipient}`;
      let hit = this.priorCache.get(key);
      // A found payment never stops being true. A miss is asked again after an hour.
      if (!hit || (!hit.value && Date.now() - hit.at > 60 * MINUTE)) {
        hit = { at: Date.now(), value: await this.sts.priorPayment(safe.chain_id, safe.address, recipient as Address) };
        this.priorCache.set(key, hit);
      }
      if (hit.value) out.push(hit.value);
    }
    return out;
  }

  private async evaluate(safe: SafeRow, t: TxRow, history: NonNullable<ActionParams['history']>): Promise<void> {
    try {
      const result = await this.runner.run(
        { chainId: safe.chain_id, safe: safe.address, guard: this.guardFor(safe.chain_id) },
        {
          tx: t.tx,
          policy: safe.policy,
          history,
          priorPayments: await this.priorPayments(safe, t.tx),
          firstSeen: t.first_seen ?? null,
          rpc: this.cfg.rpc,
        },
      );
      if (result.safeTxHash.toLowerCase() !== t.safe_tx_hash) throw new Error('co-signer answered for a different transaction');
      await this.db.query(
        `update transactions set decision = $2, result = $3, first_seen = coalesce(first_seen, $4), policy_hash = $5,
                evaluated_at = now(), eval_error = null where id = $1`,
        [t.id, result.verdict.decision, JSON.stringify(result), result.firstSeen ? JSON.stringify(result.firstSeen) : null, safe.policy_hash],
      );
      console.log(`${chain(safe.chain_id).name} ${safe.address} nonce ${t.nonce}: ${result.verdict.decision}`);
    } catch (e) {
      await this.db.query('update transactions set evaluated_at = now(), eval_error = $2, policy_hash = $3 where id = $1', [
        t.id,
        (e as Error).message.slice(0, 500),
        safe.policy_hash,
      ]);
      console.error(`evaluate ${safe.address} nonce ${t.nonce} failed:`, (e as Error).message);
    }
  }
}
