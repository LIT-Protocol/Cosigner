// Watches enrolled Safes for proposed transactions and asks the co-signer about each one.
// Nothing here is trusted by the co-signer: this process only fetches, forwards, relays and records.
import type { ActionParams, ActionResult } from '../action/main.js';
import type { Runner } from '../action/runner.js';
import { chain } from '../chains.js';
import type { RpcKeys } from '../facts/rpc.js';
import { txFromJson } from '../policy/canonical.js';
import { decodeEffects } from '../policy/decode.js';
import type { Address, Hex, Policy, SafeTxJson } from '../policy/types.js';
import { safeTxHash } from '../safe/hash.js';
import type { SafeService } from '../safe/sts.js';
import { track } from './analytics.js';
import type { Db } from './db.js';
import type { WatchHealth } from './watch-health.js';
import { notify } from './notify.js';
import { isEnforcing, type GuardState, type Onchain } from './onchain.js';
import { sanitizeError } from './sanitize.js';

export interface SafeRow {
  id: number;
  chain_id: number;
  address: Address;
  label: string | null;
  policy: Policy;
  policy_hash: Hex;
  pending_policy: Policy | null;
  pending_policy_hash: Hex | null;
  cosigner: Address;
  /** The guard and action release this Safe's co-signer key was derived with. */
  guard: Address | null;
  template_sha: string;
  owners: Address[];
  guard_state: GuardState | null;
  nonce: number | null;
  webhook_url: string | null;
  created_by: string | null;
  info: any;
}

interface TxRow {
  id: number;
  safe_tx_hash: Hex;
  nonce: number;
  tx: SafeTxJson;
  /** Owner signatures the Safe Transaction Service holds for it. */
  confirmations: number;
  decision: string | null;
  result: (Omit<ActionResult, 'approval'> & { approval: { signature: Hex; validUntil?: number } | null }) | null;
  first_seen: ActionResult['firstSeen'];
  policy_hash: string | null;
  evaluated_at: Date | null;
  eval_error: string | null;
  approval_tx: string | null;
  approval_error: string | null;
  notified: string | null;
  created_at: Date;
}

export interface WorkerConfig {
  rpc: RpcKeys;
  /** How often a held or refused transaction is looked at again. */
  recheckSeconds: number;
  /** Where the dashboard lives, for links in alerts. */
  publicOrigin: string;
  watchHealth?: WatchHealth;
}

const MINUTE = 60_000;
/** How long a passed transaction with no reported execution is looked up again. */
const SETTLE_MINUTES = 15;
/** An approval this close to expiring is renewed, so that the owners never find it lapsed. */
const RENEW_MINUTES = 10;

export class Worker {
  private priorCache = new Map<string, { at: number; value: Awaited<ReturnType<SafeService['priorPayment']>> }>();
  private busy = new Set<number>();

  constructor(
    private db: Db,
    private sts: SafeService,
    private runner: Runner,
    private chainView: Onchain,
    private cfg: WorkerConfig,
  ) {}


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
      const clean = sanitizeError(e, 500);
      console.error(`poll ${safe.address} failed:`, clean);
      await this.db.query('update safes set polled_at = now(), poll_error = $2 where id = $1', [safe.id, clean]);
    } finally {
      // Retry even when the queue provider is down or no verdict needs re-evaluation.
      if (safe.webhook_url) {
        await this.deliverAlerts(safe).catch((error) => console.error('Alert delivery failed:', sanitizeError(error)));
      }
      this.busy.delete(safe.id);
    }
  }

  private async poll(safe: SafeRow): Promise<void> {
    const guard = safe.guard;
    const state = await this.chainView.safeState(safe.chain_id, safe.address, guard);
    const nonce = state.nonce;

    const nowSec = state.blockTimestamp ?? Math.floor(Date.now() / 1000);
    const enforcing = isEnforcing(state.guard, guard, safe.cosigner, nowSec);

    // A policy saved under enforcement takes effect once the Safe has registered its hash.
    // Match the exact pending hash in SQL so a concurrently saved newer pending policy is not promoted by mistake.
    const onchainPolicyHash = state.guard?.policyHash?.toLowerCase() ?? null;
    if (enforcing && safe.pending_policy && onchainPolicyHash && onchainPolicyHash === safe.pending_policy_hash) {
      const updated = await this.db.query(
        `update safes set policy = $2, policy_hash = $3, pending_policy = null, pending_policy_hash = null
         where id = $1 and pending_policy_hash = $3`,
        [safe.id, safe.pending_policy, safe.pending_policy_hash],
      );
      if (updated.rowCount === 1) {
        safe = { ...safe, policy: safe.pending_policy, policy_hash: safe.pending_policy_hash!, pending_policy: null, pending_policy_hash: null };
      }
    } else if (
      enforcing &&
      onchainPolicyHash &&
      !/^0x0{64}$/.test(onchainPolicyHash) &&
      onchainPolicyHash !== safe.policy_hash.toLowerCase()
    ) {
      // Only while actively enforcing: recover an earlier archived policy document if an owner
      // edited rules while an install or setPolicyHash transaction was waiting in Safe's queue.
      // Condition on the observed policy_hash and preserve the newer draft as pending_policy so
      // no user edit is silently lost.
      const archived = await this.db.query<{ policy: Policy }>(
        'select policy from policy_versions where chain_id = $1 and address = $2 and policy_hash = $3',
        [safe.chain_id, safe.address, onchainPolicyHash],
      ).catch(() => ({ rows: [] as { policy: Policy }[] }));
      if (archived.rows[0]) {
        const res = await this.db.query(
          `update safes
           set policy = $2,
               policy_hash = $3,
               pending_policy = coalesce(pending_policy, policy),
               pending_policy_hash = coalesce(pending_policy_hash, policy_hash)
           where id = $1 and policy_hash = $4`,
          [safe.id, archived.rows[0].policy, onchainPolicyHash, safe.policy_hash],
        );
        if (res.rowCount === 1) {
          const prevPolicy = safe.policy;
          const prevHash = safe.policy_hash;
          safe = {
            ...safe,
            policy: archived.rows[0].policy,
            policy_hash: onchainPolicyHash as Hex,
            pending_policy: safe.pending_policy ?? prevPolicy,
            pending_policy_hash: safe.pending_policy_hash ?? prevHash,
          };
          console.log(`${safe.address}: recovered archived policy ${onchainPolicyHash} matching on-chain guard`);
        }
      }
    }
    // Threshold, version, singleton, proxy hash, contract owners and modules come from the chain,
    // so they are right before Safe Transaction Service indexes the Safe and stay right on changes.
    await this.db.query(
      `update safes set owners = $2, guard_state = $3, nonce = $4, info = coalesce(info, '{}'::jsonb) || $5::jsonb where id = $1`,
      [
        safe.id,
        state.owners,
        state.guard ? JSON.stringify(state.guard) : null,
        nonce,
        JSON.stringify({
          threshold: state.threshold,
          modules: state.modules,
          fallbackHandler: state.fallbackHandler,
          ...(state.singleton ? { singleton: state.singleton } : {}),
          ...(state.proxyCodeHash ? { proxyCodeHash: state.proxyCodeHash } : {}),
          ...(state.contractOwners ? { contractOwners: state.contractOwners } : {}),
          ...(state.unknownOwnerCodes ? { unknownOwnerCodes: state.unknownOwnerCodes } : {}),
          blockTimestamp: nowSec,
          ...(state.version ? { version: state.version } : {}),
        }),
      ],
    );
    // If the guard's generation changed on-chain, any cached approval signatures from the prior
    // epoch are void and must be re-evaluated.
    if (
      state.guard?.generation !== undefined &&
      safe.guard_state?.generation !== undefined &&
      state.guard.generation !== safe.guard_state.generation
    ) {
      await this.db.query(
        `update transactions
         set evaluated_at = null, approval_tx = null, approval_error = null,
             result = case when result is not null then result - 'approval' else null end
         where safe_id = $1 and status = 'queued' and decision = 'sign'`,
        [safe.id],
      );
    }
    // The step that matters most happens on-chain, where no browser sees it.
    if (safe.created_by && safe.nonce !== null && enforcing !== isEnforcing(safe.guard_state, guard, safe.cosigner)) {
      track(new URL(this.cfg.publicOrigin), `wallet:${safe.created_by}`, enforcing ? 'enforcement_enabled' : 'enforcement_ended', {
        chain: chain(safe.chain_id).name,
        threshold: state.threshold,
        owners: state.owners.length,
      });
    }

    const pendingLimit = 30;
    const pending = await this.sts.pending(safe.chain_id, safe.address, nonce, pendingLimit);
    const live = new Set<string>();
    let maxPendingNonce = -1;
    for (const p of pending) {
      // Record only proposals whose fields really hash to what the service says.
      try {
        if (safeTxHash(safe.chain_id, safe.address, txFromJson(p.tx)) !== p.safeTxHash.toLowerCase()) continue;
      } catch {
        continue;
      }
      const pNonce = Number(p.tx.nonce);
      if (pNonce > maxPendingNonce) maxPendingNonce = pNonce;
      live.add(p.safeTxHash.toLowerCase());
      await this.db.query(
        `insert into transactions (safe_id, safe_tx_hash, nonce, tx, proposed_at, confirmations)
         values ($1, $2, $3, $4, $5, $6)
         on conflict (safe_id, safe_tx_hash) do update set confirmations = excluded.confirmations, status = 'queued'`,
        [safe.id, p.safeTxHash.toLowerCase(), pNonce, p.tx, p.submissionDate, p.confirmations.length],
      );
    }

    // Settle rows that are no longer queued.
    const { rows: queued } = await this.db.query<TxRow>(
      `select * from transactions where safe_id = $1 and status = 'queued' order by nonce`,
      [safe.id],
    );
    // A passed nonce means the transaction was executed or replaced. The Safe Transaction Service
    // can report an execution some time after the chain does, so "replaced" is looked up again for
    // a while before it is taken as final.
    const passed = queued.filter((t) => t.nonce < nonce);
    const { rows: unsettled } = await this.db.query<TxRow>(
      `select * from transactions where safe_id = $1 and status = 'dropped' and execution_tx is null
         and settled_at > now() - interval '${SETTLE_MINUTES} minutes'`,
      [safe.id],
    );
    const check = [...passed, ...unsettled];
    if (check.length) {
      const since = new Date(Math.min(...check.map((t) => t.created_at.getTime())) - 60 * MINUTE);
      const done = await this.sts.executedSince(safe.chain_id, safe.address, since, 100);
      const byHash = new Map(done.map((d) => [d.safeTxHash.toLowerCase(), d]));
      for (const t of check) {
        const d = byHash.get(t.safe_tx_hash);
        await this.db.query(
          'update transactions set status = $2, execution_tx = $3, settled_at = coalesce(settled_at, now()) where id = $1',
          [t.id, d ? 'executed' : 'dropped', d?.transactionHash ?? null],
        );
      }
    }
    const pendingTruncated = pending.length >= pendingLimit;
    for (const t of queued) {
      if (t.nonce >= nonce && !live.has(t.safe_tx_hash) && (!pendingTruncated || t.nonce < maxPendingNonce)) {
        await this.db.query(`update transactions set status = 'dropped' where id = $1`, [t.id]);
      }
    }

    const front = queued.filter((t) => t.nonce === nonce && live.has(t.safe_tx_hash));
    // Reconcile front-of-queue `sign` transactions against actual on-chain guard state:
    // 1) If someone relayed the approval manually (e.g. from the wallet fallback button or without a
    //    server relayer), mark it confirmed on-chain so the dashboard flips to Co-signed.
    // 2) If a previously relayed, NOT-yet-expired approval disappeared on-chain (generation bump
    //    during a crash, chain reorg), clear it so it is re-evaluated immediately. Leave ordinary
    //    expirations untouched so isDue() still enforces the confirmations >= threshold - 1 gate.
    if (enforcing && guard && typeof this.chainView.isApprovedOnchain === 'function') {
      for (const t of front) {
        if (t.decision !== 'sign') continue;
        const validUntil = t.result?.approval?.validUntil;
        const expectedLive = validUntil === undefined || validUntil > nowSec;
        if (!t.approval_tx) {
          // Require on-chain approvedUntil >= validUntil (when expiring) so a still-live *older*
          // approval cannot falsely mark a freshly renewed approval as already relayed.
          const minUntil = validUntil !== undefined ? Math.max(validUntil, nowSec) : nowSec;
          const onchainOk = await this.chainView
            .isApprovedOnchain(safe.chain_id, guard, safe.address, t.safe_tx_hash, minUntil)
            .catch(() => false);
          if (onchainOk) {
            await this.db.query(
              `update transactions set approval_tx = 'already', approval_error = null where id = $1 and approval_tx is null`,
              [t.id],
            );
            t.approval_tx = 'already';
            t.approval_error = null;
          }
          continue;
        }
        if (!expectedLive) continue;
        const stillApproved = await this.chainView
          .isApprovedOnchain(safe.chain_id, guard, safe.address, t.safe_tx_hash, nowSec)
          .catch(() => true);
        if (!stillApproved) {
          await this.db.query(
            `update transactions
             set evaluated_at = null, approval_tx = null, approval_error = null,
                 result = case when result is not null then result - 'approval' else null end
             where id = $1`,
            [t.id],
          );
          t.evaluated_at = null;
          t.approval_tx = null;
          t.approval_error = null;
          if (t.result) t.result = { ...t.result, approval: null };
        }
      }
    }
    const due = front.filter((t) => this.isDue(t, safe, enforcing, state.threshold));
    if (due.length) {
      const history = await this.windowHistory(safe, nonce);
      for (const t of due) await this.evaluate(safe, t, history, enforcing);
    }

    // Relay any approval that is not on-chain yet (also retries earlier failures).
    if (enforcing && guard && this.chainView.relayerAddress) {
      const { rows } = await this.db.query<TxRow>(
        `select * from transactions where safe_id = $1 and status = 'queued' and nonce = $2 and decision = 'sign' and approval_tx is null`,
        [safe.id, nonce],
      );
      const relayNow = Math.max(Math.floor(Date.now() / 1000), nowSec);
      for (const t of rows) {
        const approval = t.result?.approval;
        if (!live.has(t.safe_tx_hash) || !approval || (approval.validUntil !== undefined && approval.validUntil <= relayNow)) continue;
        try {
          const tx = await this.chainView.relayApproval(safe.chain_id, guard, safe.address, t.safe_tx_hash, approval.validUntil, approval.signature);
          await this.db.query('update transactions set approval_tx = $2, approval_error = null where id = $1', [t.id, tx]);
          console.log(`${safe.address} nonce ${t.nonce}: approval relayed (${tx})`);
        } catch (e) {
          const clean = sanitizeError(e, 500);
          await this.db.query('update transactions set approval_error = $2 where id = $1', [t.id, clean]);
          console.error(`relay for ${safe.address} nonce ${t.nonce} failed:`, clean);
        }
      }
    }
    await this.cfg.watchHealth?.afterPoll(safe.chain_id, safe.address, nonce, this.runner, this.cfg.rpc)
      .catch((error) => console.error('Watch health check failed:', error));

  }

  async windowHistory(safe: SafeRow, nonce: number): Promise<NonNullable<ActionParams['history']>> {
    if (!safe.policy.rules.outflowLimit) return [];
    const windowHours = safe.policy.rules.outflowLimit.windowHours;
    // Match collectFacts' block-based window so slower block times (e.g. Arbitrum) never miss a tx.
    const nonceThen = await this.chainView.windowStartNonce(safe.chain_id, safe.address, windowHours);
    if (nonceThen !== null) {
      if (nonceThen >= nonce) return [];
      const want = Math.min(50, Math.max(10, nonce - nonceThen + 5));
      return (await this.sts.recentExecuted(safe.chain_id, safe.address, want))
        .filter((p) => p.transactionHash && Number(p.tx.nonce) >= nonceThen)
        .map((p) => ({ tx: p.tx, executionTxHash: p.transactionHash! }));
    }
    return (await this.sts.executedSince(safe.chain_id, safe.address, new Date(Date.now() - (windowHours + 6) * 60 * MINUTE)))
      .filter((p) => p.transactionHash)
      .map((p) => ({ tx: p.tx, executionTxHash: p.transactionHash! }));
  }

  private isDue(t: TxRow, safe: SafeRow, enforcing: boolean, threshold: number): boolean {
    if (!t.evaluated_at) return true;
    if (t.policy_hash !== safe.policy_hash) return true;
    const age = Date.now() - t.evaluated_at.getTime();
    if (t.eval_error) return age > MINUTE;
    if (t.decision === 'sign') {
      // Judged while only watching, so no approval was issued: ask again now that one is needed.
      if (enforcing && !t.result?.approval?.signature) return true;
      // Recover automatically if a cached signature failed on-chain because the guard epoch moved,
      // the approval expired before it could be relayed, or the relay tx reverted on-chain.
      if (
        enforcing &&
        !t.approval_tx &&
        t.approval_error &&
        /BadSignature|ApprovalExpired|NotEnforcing|NotSetUp|0x5cd5d233|0x955b334a|0x31041039|0x3c3b8c35|reverted/i.test(
          t.approval_error,
        )
      ) {
        return age > MINUTE;
      }
      // An approval lapses. It is renewed, at the relayer's expense, only for a transaction that
      // could execute soon: one signature short at most, since the last owner signs as they execute.
      const until = t.result?.approval?.validUntil;
      if (!until || until * 1000 - Date.now() > RENEW_MINUTES * MINUTE) return false;
      return t.confirmations >= threshold - 1;
    }
    // Refused only because something could not be established yet (the Safe service lagging the
    // chain, usually): try again soon.
    if (t.result?.verdict.reasons.some((r) => r.rule === 'facts')) return age > MINUTE / 2;
    const until = t.result?.verdict.holdUntil;
    if (t.decision === 'hold' && until && until * 1000 <= Date.now() && age > MINUTE) return true;
    return age > this.cfg.recheckSeconds * 1000;
  }

  private async priorPayments(safe: SafeRow, tx: SafeTxJson): Promise<NonNullable<ActionParams['priorPayments']>> {
    const allow = new Set(safe.policy.allowlist.map((a) => a.address.toLowerCase()));
    const who = new Set<string>();
    for (const e of decodeEffects(txFromJson(tx), { safe: safe.address, guard: safe.guard })) {
      const a = e.kind === 'nativeTransfer' || e.kind === 'erc20Transfer' ? e.to : e.kind === 'erc20Approve' ? e.spender : e.kind === 'call' ? e.to : null;
      if (a && !allow.has(a.toLowerCase())) who.add(a.toLowerCase());
    }
    const out: NonNullable<ActionParams['priorPayments']> = [];
    for (const recipient of [...who].slice(0, 10)) {
      const key = `${safe.chain_id}:${safe.address}:${recipient}`;
      let hit = this.priorCache.get(key);
      // A found payment never stops being true. A miss is asked again after an hour.
      if (!hit || (!hit.value && Date.now() - hit.at > 60 * MINUTE)) {
        if (this.priorCache.size > 10_000) this.priorCache.clear();
        hit = { at: Date.now(), value: await this.sts.priorPayment(safe.chain_id, safe.address, recipient as Address) };
        this.priorCache.set(key, hit);
      }
      if (hit.value) out.push(hit.value);
    }
    return out;
  }

  private async deliverAlerts(safe: SafeRow): Promise<void> {
    // Claim one at a time. A crashed sender leaves a short lease, never a delivery receipt.
    for (let count = 0; count < 10; count++) {
      const { rows } = await this.db.query<{
        id: number;
        nonce: number;
        result: ActionResult;
        webhook_url: string;
        evaluated_at: Date | null;
        lease: string;
      }>(
        `update transactions t set alert_due_at = now() + interval '1 minute'
         from safes s
         where s.id = $1 and s.webhook_url is not null and t.id = (
           select id from transactions where safe_id = $1 and alert_due_at <= now()
           order by alert_due_at, id limit 1 for update skip locked
         )
         returning t.id, t.nonce, t.result, s.webhook_url, t.evaluated_at, t.alert_due_at::text as lease`,
        [safe.id],
      );
      const item = rows[0];
      if (!item) break;
      const { verdict, enforcing } = item.result;
      const labels = {
        sign: enforcing ? 'Policy passed' : 'Would co-sign',
        hold: 'Held',
        refuse: enforcing ? 'Refused' : 'Would refuse',
      };
      const why = verdict.reasons.filter((r) => r.level === 'refuse' || r.level === 'hold').map((r) => `• ${r.message}`);
      const delivered = await notify(item.webhook_url, [
        `*${labels[verdict.decision]}*: ${safe.label ?? safe.address} (${chain(safe.chain_id).name}), transaction #${item.nonce}`,
        ...why,
        ...(item.evaluated_at ? [`Checked ${item.evaluated_at.toISOString()}`] : []),
        `${this.cfg.publicOrigin}/app#/safe/${safe.id}`,
      ].join('\n'));
      await this.db.query(
        `update transactions set notified = case when $3 then decision else notified end,
                alert_failed = not $3, alert_due_at = case when $3 then null else now() + interval '1 minute' end
         where id = $1 and alert_due_at = $2 and decision = $4`,
        [item.id, item.lease, delivered, verdict.decision],
      );
      // One unavailable channel should not stall polls for the other Safes.
      if (!delivered) break;
    }
  }

  private async evaluate(safe: SafeRow, t: TxRow, history: NonNullable<ActionParams['history']>, enforcing: boolean): Promise<void> {
    try {
      const result = await this.runner.run(
        { chainId: safe.chain_id, safe: safe.address, guard: safe.guard, release: safe.template_sha },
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
      const decision = result.verdict.decision;
      const unsettled = decision === 'refuse' && result.verdict.reasons.every((r) => r.level !== 'refuse' || r.rule === 'facts');
      const alert = !!safe.webhook_url && !unsettled && (decision !== 'sign' || t.notified !== null || enforcing);
      // Queue the latest verdict atomically. Rechecking the same decision preserves any retry or lease.
      await this.db.query(
        `update transactions set decision = $2, result = $3, first_seen = coalesce(first_seen, $4), policy_hash = $5,
                evaluated_at = now(), eval_error = null, approval_tx = null, approval_error = null,
                alert_due_at = case
                  when not $6 or notified is not distinct from $2 then null
                  when decision = $2 then coalesce(alert_due_at, now())
                  else now() end,
                alert_failed = alert_failed and $6 and decision is not distinct from $2 and notified is distinct from $2
         where id = $1`,
        [t.id, decision, JSON.stringify(result), result.firstSeen ? JSON.stringify(result.firstSeen) : null, safe.policy_hash, alert],
      );
      console.log(`${chain(safe.chain_id).name} ${safe.address} nonce ${t.nonce}: ${decision}`);
    } catch (e) {
      const clean = sanitizeError(e, 500);
      await this.db.query('update transactions set evaluated_at = now(), eval_error = $2, policy_hash = $3 where id = $1', [
        t.id,
        clean,
        safe.policy_hash,
      ]);
      console.error(`evaluate ${safe.address} nonce ${t.nonce} failed:`, clean);
    }
  }
}
