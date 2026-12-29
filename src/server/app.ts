import { existsSync, readFileSync } from 'node:fs';
import { createServer, type IncomingMessage, type Server, type ServerResponse } from 'node:http';
import { zeroAddress } from 'viem';
import { currentRelease, type Runner } from '../action/runner.js';
import { CHAINS, chain } from '../chains.js';
import type { RpcKeys } from '../facts/rpc.js';
import { policyHash, txFromJson } from '../policy/canonical.js';
import { decodeEffects } from '../policy/decode.js';
import { defaultPolicy } from '../policy/defaults.js';
import type { Address, Hex, Policy, SafeTxJson } from '../policy/types.js';
import { validatePolicy } from '../policy/validate.js';
import type { SafeService } from '../safe/sts.js';
import { track } from './analytics.js';
import type { Auth, Who } from './auth.js';
import type { Db } from './db.js';
import { findBlockedGate, signatureState } from './gates.js';
import { clientIp, RateLimit } from './limit.js';
import { notify, validWebhook } from './notify.js';
import {
  isEnforcing,
  isKnownGuard,
  type GuardState,
  type Onchain,
  type SafeState,
} from './onchain.js';
import { plan, type PlanKind } from './plans.js';
import {
  assessSafeCompatibility,
  preflightCosigner,
  preflightEnable,
  preflightExit,
  preflightRemove,
  PreflightTransportError,
  type PreflightOutcome,
} from './preflight.js';
import { sanitizeError } from './sanitize.js';
import { findSafe, HISTORY_LIMIT, scanSafe, type ScanReport } from './scan.js';
import type { WatchHealth } from './watch-health.js';
import type { SafeRow, Worker } from './worker.js';

export class HttpError extends Error {
  constructor(
    public status: number,
    message: string,
  ) {
    super(message);
  }
}

export interface AppDeps {
  db: Db;
  auth: Auth;
  sts: SafeService;
  runner: Runner;
  chainView: Onchain;
  worker: Worker;
  origin: URL;
  guards: Record<number, Address | null>;
  rpc: RpcKeys;
  pollSeconds: number;
  maxSafesPerOwner: number;
  maxSafesTotal: number;
  scanDailyLimit: number;
  leadsWebhook: string | null;
  watchHealth: WatchHealth;
  webDir?: URL;
  /** Override rate limit thresholds (primarily for tests). */
  limits?: {
    planPerSafe?: number;
    planPerWallet?: number;
    enrollPerWallet?: number;
    policyPerSafe?: number;
  };
  /** Override max archived policy_versions rows per Safe (default 200). */
  maxPolicyVersionsPerSafe?: number;
}

const STATIC: Record<string, string> = {
  '/': 'home.html',
  '/scan': 'scan.html',
  '/pricing': 'pricing.html',
  '/app': 'app.html',
  '/app.js': 'app.js',
  '/app.css': 'app.css',
  '/guide/builder-1-drop.png': 'guide/builder-1-drop.png',
  '/guide/builder-2-create.png': 'guide/builder-2-create.png',
  '/guide/builder-3-send.png': 'guide/builder-3-send.png',
  '/site.js': 'site.js',
  '/site.css': 'site.css',
  '/style.css': 'style.css',
  '/favicon.svg': 'favicon.svg',
};
const TYPES: Record<string, string> = {
  html: 'text/html; charset=utf-8',
  js: 'text/javascript; charset=utf-8',
  css: 'text/css; charset=utf-8',
  svg: 'image/svg+xml',
  png: 'image/png',
};
const CSP =
  "default-src 'self'; style-src 'self' https://fonts.googleapis.com; font-src https://fonts.gstatic.com; img-src 'self' data:; connect-src 'self' https://us.i.posthog.com; frame-ancestors 'none'; base-uri 'none'; form-action 'self'";

const txColumns = `id, safe_tx_hash, nonce, tx, proposed_at, confirmations, status, execution_tx, decision,
  result, evaluated_at, eval_error, approval_tx, approval_error, alert_failed`;
const SCAN_CACHE_MINUTES = 60;
const COSIGNER_CACHE_TTL_MS = 60_000;

async function body(req: IncomingMessage): Promise<any> {
  if (!/^application\/json/.test(req.headers['content-type'] ?? '')) throw new HttpError(415, 'send JSON');
  const chunks: Buffer[] = [];
  let size = 0;
  for await (const c of req) {
    size += c.length;
    if (size > 512 * 1024) throw new HttpError(413, 'body too large');
    chunks.push(c);
  }
  try {
    return JSON.parse(Buffer.concat(chunks).toString('utf8') || '{}');
  } catch {
    throw new HttpError(400, 'body is not JSON');
  }
}

function canSee(who: Who, safe: SafeRow): boolean {
  if (!who) return false;
  if (who.kind === 'admin') return true;
  return safe.owners.includes(who.address);
}

/** True if a queued Safe transaction would install, configure, or re-enable a Cosigner guard. */
export function txTouchesGuardInstall(tx: SafeTxJson, safe: Address, guard: Address | null): boolean {
  try {
    const parsed = txFromJson(tx);
    // Check direct setGuard(0) so removing a guard is not misclassified as installing one.
    const data = (parsed.data || '0x').toLowerCase();
    if (
      parsed.operation === 0 &&
      parsed.to.toLowerCase() === safe.toLowerCase() &&
      data.startsWith('0xe19a9dd9') &&
      data.slice(10, 74).padEnd(64, '0') === '0'.repeat(64)
    ) {
      return false;
    }
    const effects = decodeEffects(parsed, { safe, guard });
    return effects.some(
      (e) =>
        e.kind === 'authority' &&
        (e.action === 'setGuard' ||
          e.action === 'guard.setup' ||
          e.action === 'guard.setCosigner' ||
          e.action === 'guard.cancelDisable'),
    );
  } catch {
    return false;
  }
}

/** Accepts an address, Safe's `base:0x…` form, or a Safe{Wallet} link. */
export function parseSafeRef(raw: string): { address: Address; chainId: number | null } | null {
  const m = raw.match(/(?:\b(eth|base|arb1):)?(0x[0-9a-fA-F]{40})(?![0-9a-fA-F])/);
  if (!m) return null;
  const byPrefix = m[1] ? Object.values(CHAINS).find((c) => c.safeSlug === m[1]) : undefined;
  return { address: m[2]!.toLowerCase() as Address, chainId: byPrefix?.id ?? null };
}

/**
 * Normalizes a SafeRow to target the actually-installed known Cosigner guard (e.g. a legacy v1–v3
 * guard) when generating `exit` or `remove` plans for a Safe enrolled with a newer guard.
 */
function targetInstalledGuard(safe: SafeRow, live: SafeState | null, fallbackGuard: Address): { guard: Address; safeForPlan: SafeRow } {
  const installed = (live?.guard?.installed ?? safe.guard_state?.installed ?? zeroAddress).toLowerCase() as Address;
  if (isKnownGuard(installed) && installed !== fallbackGuard.toLowerCase()) {
    const icfg = live?.guard?.installedConfig ?? safe.guard_state?.installedConfig;
    const guardState: GuardState = {
      installed,
      cosigner: icfg?.cosigner ?? zeroAddress,
      policyHash: icfg?.policyHash ?? (`0x${'0'.repeat(64)}` as Hex),
      exitDelay: icfg?.exitDelay ?? 0,
      disableAt: icfg?.disableAt ?? 0,
    };
    return { guard: installed, safeForPlan: { ...safe, guard_state: guardState } };
  }
  return { guard: fallbackGuard, safeForPlan: safe };
}

export function createCosignerServer(deps: AppDeps): Server {
  const { db, auth, sts, runner, chainView, worker, origin, guards, rpc, pollSeconds, maxSafesPerOwner, scanDailyLimit, leadsWebhook, watchHealth } =
    deps;
  const webDir = deps.webDir ?? new URL('../../dist/web/', import.meta.url);
  const maxVersions = deps.maxPolicyVersionsPerSafe ?? 200;

  const scanLimit = new RateLimit(12, 10 * 60_000);
  const leadLimit = new RateLimit(5, 60 * 60_000);
  const authLimit = new RateLimit(30, 10 * 60_000);
  const alertLimit = new RateLimit(5, 10 * 60_000);
  const liveStatusLimit = new RateLimit(30, 60_000);
  const enrollWalletLimit = new RateLimit(deps.limits?.enrollPerWallet ?? 10, 10 * 60_000);
  const enrollIpLimit = new RateLimit(30, 10 * 60_000);
  const policySafeLimit = new RateLimit(deps.limits?.policyPerSafe ?? 20, 10 * 60_000);
  const policyWalletLimit = new RateLimit(40, 10 * 60_000);
  const planSafeLimit = new RateLimit(deps.limits?.planPerSafe ?? 12, 10 * 60_000);
  const planWalletLimit = new RateLimit(deps.limits?.planPerWallet ?? 25, 10 * 60_000);

  const lastCheck = new Map<number, number>();
  const cosignerCheckCache = new Map<string, number>();
  const cosignerCheckInFlight = new Map<string, Promise<void>>();

  async function archivePolicyVersion(
    chainId: number,
    address: Address,
    hash: Hex,
    policy: Policy,
    keepHashes: readonly (string | null | undefined)[],
  ): Promise<void> {
    await db
      .query(
        'insert into policy_versions (chain_id, address, policy_hash, policy) values ($1, $2, $3, $4) on conflict do nothing',
        [chainId, address, hash, policy],
      )
      .catch(() => {});
    const keep = [...new Set([hash.toLowerCase(), ...keepHashes.filter((h): h is string => !!h).map((h) => h.toLowerCase())])];
    await db
      .query(
        `delete from policy_versions
         where (chain_id, address, policy_hash) in (
           select chain_id, address, policy_hash
           from policy_versions
           where chain_id = $1 and address = $2 and not (policy_hash = any($3::text[]))
           order by created_at desc
           offset $4
         )`,
        [chainId, address, keep, Math.max(1, maxVersions - keep.length)],
      )
      .catch(() => {});
  }

  async function verifyCosignerReady(
    safe: SafeRow,
    guard: Address,
    policy: Policy,
    pHash: Hex,
    nonce: number,
    ignorePolicyMismatch: boolean,
  ): Promise<void> {
    const key = `${safe.chain_id}:${safe.address}:${safe.template_sha}:${pHash.toLowerCase()}:${nonce}:${ignorePolicyMismatch ? '1' : '0'}`;
    const cachedAt = cosignerCheckCache.get(key);
    if (cachedAt && Date.now() - cachedAt < COSIGNER_CACHE_TTL_MS) return;

    const existing = cosignerCheckInFlight.get(key);
    if (existing) return existing;

    const runCheck = (async () => {
      const history = await worker.windowHistory({ ...safe, policy }, nonce);
      await preflightCosigner(runner, {
        chainId: safe.chain_id,
        safe: safe.address,
        guard,
        release: safe.template_sha,
        expectedCosigner: safe.cosigner,
        policy,
        policyHash: pHash,
        nonce,
        history,
        rpc,
        ignorePolicyMismatch,
      });
      if (cosignerCheckCache.size > 5_000) cosignerCheckCache.clear();
      cosignerCheckCache.set(key, Date.now());
    })();

    cosignerCheckInFlight.set(key, runCheck);
    try {
      await runCheck;
    } finally {
      cosignerCheckInFlight.delete(key);
    }
  }

  async function safeFor(who: Who, id: string, verifyLiveOwner = false): Promise<SafeRow> {
    const { rows } = await db.query<SafeRow>('select * from safes where id = $1', [id]);
    // The same answer whether the Safe is missing or not yours.
    if (!rows[0] || !canSee(who, rows[0])) throw new HttpError(404, 'not found');
    const safe = rows[0];
    if (verifyLiveOwner && who?.kind === 'owner') {
      const liveOwners = await chainView.owners(safe.chain_id, safe.address).catch((e) => {
        console.error(`live owner check for ${safe.address} failed:`, sanitizeError(e));
        return null;
      });
      if (!liveOwners) throw new HttpError(503, 'Could not verify Safe ownership on-chain. Try again shortly.');
      if (liveOwners.length !== safe.owners.length || liveOwners.some((o, i) => o !== safe.owners[i])) {
        await db.query('update safes set owners = $2 where id = $1', [safe.id, liveOwners]);
        safe.owners = liveOwners;
      }
      if (!liveOwners.includes(who.address)) throw new HttpError(404, 'not found');
    }
    return safe;
  }

  /** What the dashboard shows for one Safe. */
  function present(
    safe: SafeRow & { polled_at?: Date; poll_error?: string; queued?: number },
    queuedGuardInstallNonces: number[] = [],
  ) {
    const guard = safe.guard;
    const blockTimestamp: number | null = typeof safe.info?.blockTimestamp === 'number' ? safe.info.blockTimestamp : null;
    const nowSec = blockTimestamp ?? Date.now() / 1000;
    const compatibility = assessSafeCompatibility(
      {
        version: safe.info?.version ?? null,
        singleton: safe.info?.singleton ?? null,
        proxyCodeHash: safe.info?.proxyCodeHash ?? null,
        owners: safe.owners,
        contractOwners: safe.info?.contractOwners ?? [],
        unknownOwnerCodes: safe.info?.unknownOwnerCodes ?? [],
        threshold: safe.info?.threshold ?? null,
        guard: safe.guard_state,
      },
      guard,
      safe.cosigner,
      nowSec,
    );
    const installed = safe.guard_state?.installed?.toLowerCase() ?? zeroAddress;
    const installedCosignerGuard = isKnownGuard(installed) || (!!guard && installed === guard.toLowerCase());
    return {
      id: safe.id,
      chainId: safe.chain_id,
      chain: chain(safe.chain_id).name,
      explorer: chain(safe.chain_id).explorer,
      address: safe.address,
      label: safe.label,
      cosigner: safe.cosigner,
      owners: safe.owners,
      threshold: safe.info?.threshold ?? null,
      version: safe.info?.version ?? null,
      singleton: safe.info?.singleton ?? null,
      modules: safe.info?.modules ?? [],
      nonce: safe.nonce,
      guard,
      guardState: safe.guard_state,
      installedCosignerGuard,
      blockTimestamp,
      compatibility,
      queuedGuardInstallNonces,
      pollStale: !safe.polled_at || Date.now() - safe.polled_at.getTime() > 3 * pollSeconds * 1000,
      enforcing: isEnforcing(safe.guard_state, guard, safe.cosigner, nowSec),
      // Whether the owners can sign for the Safe off-chain, where no guard sees it.
      signatures: guard ? signatureState(guard, safe.info?.fallbackHandler).kind : null,
      policy: safe.policy,
      policyHash: safe.policy_hash,
      pendingPolicy: safe.pending_policy,
      pendingPolicyHash: safe.pending_policy_hash,
      webhookUrl: safe.webhook_url,
      polledAt: safe.polled_at ?? null,
      pollError: safe.poll_error ?? null,
      queued: safe.queued,
    };
  }

  async function scan(req: IncomingMessage, url: URL): Promise<ScanReport & { alsoOn: { id: number; name: string }[] }> {
    const ref = parseSafeRef((url.searchParams.get('safe') ?? '').slice(0, 300));
    if (!ref) throw new HttpError(400, 'paste a Safe address, like 0x… or base:0x…');
    const asked = Number(url.searchParams.get('chainId')) || ref.chainId;
    if (asked && !CHAINS[asked]) throw new HttpError(400, 'unsupported chain');

    const chains = asked ? [asked] : await findSafe((id) => chainView.client(id), ref.address);
    if (!chains.length) throw new HttpError(404, 'Could not verify a Safe on Ethereum, Base or Arbitrum. Check the address or try again shortly.');
    const chainId = chains[0]!;
    const alsoOn = chains.slice(1).map((id) => ({ id, name: chain(id).name }));

    const cached = await db.query<{ report: ScanReport }>(
      `select report from scans where chain_id = $1 and address = $2 and report->'unavailable' = '[]'::jsonb
         and created_at > now() - interval '${SCAN_CACHE_MINUTES} minutes'
       order by created_at desc limit 1`,
      [chainId, ref.address],
    );
    if (cached.rows[0]) return { ...cached.rows[0].report, alsoOn };

    if (!scanLimit.take(clientIp(req))) throw new HttpError(429, 'too many scans from this connection. Try again in a few minutes.');
    if (scanDailyLimit > 0) {
      const today = await db.query<{ n: number }>(`select count(*)::int as n from scans where created_at > now() - interval '24 hours'`);
      if (today.rows[0]!.n >= scanDailyLimit) throw new HttpError(429, 'daily scan limit reached. Try again tomorrow.');
    }

    const report = await scanSafe(chainView.client(chainId), chainId, ref.address, guards[chainId] ?? null, () =>
      sts.recentExecuted(chainId, ref.address, HISTORY_LIMIT),
    );
    if (!report) throw new HttpError(404, `Could not verify owners, threshold and nonce on ${chain(chainId).name}. Check the Safe address or try again shortly.`);
    await db.query('insert into scans (chain_id, address, report) values ($1, $2, $3)', [chainId, ref.address, report]);
    const high = report.findings.filter((f) => f.level === 'high').length;
    if (leadsWebhook && !report.unavailable.length && report.funds.usd !== null && (report.funds.usd >= 100_000 || high > 0)) {
      void notify(
        leadsWebhook,
        [
          `*Safe scanned*: ${ref.address} (${report.chain}, ${report.setup.threshold}/${report.setup.owners})`,
          `Funds: $${Math.round(report.funds.usd).toLocaleString('en-US')}${high ? ` · ${high} high finding${high === 1 ? '' : 's'}` : ''}`,
          `${origin.origin}/scan?safe=${chain(chainId).safeSlug}:${ref.address}`,
        ].join('\n'),
      );
    }
    return { ...report, alsoOn };
  }

  async function lead(req: IncomingMessage): Promise<{ ok: true }> {
    const b = await body(req);
    const text = (v: unknown, max: number) => (typeof v === 'string' && v.trim() ? v.trim().slice(0, max) : null);
    const email = text(b.email, 200);
    if (!email || !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email)) throw new HttpError(400, 'that does not look like an email address');
    if (!leadLimit.take(clientIp(req))) throw new HttpError(429, 'we already have your request. Thank you.');
    const ref = parseSafeRef(text(b.safe, 300) ?? '');
    const chainId = CHAINS[Number(b.chainId)] ? Number(b.chainId) : (ref?.chainId ?? null);
    const planName = text(b.plan, 40);
    const note = text(b.note, 1000);
    await db.query('insert into leads (email, plan, chain_id, safe, note) values ($1, $2, $3, $4, $5)', [
      email,
      planName,
      chainId,
      ref?.address ?? null,
      note,
    ]);
    if (leadsWebhook) {
      void notify(
        leadsWebhook,
        [
          `*Cosigner access request*: ${email}`,
          planName && `Plan: ${planName}`,
          ref && `Safe: ${ref.address}${chainId ? ` (${chain(chainId).name})` : ''}`,
          note && `Note: ${note}`,
        ]
          .filter(Boolean)
          .join('\n'),
      );
    }
    return { ok: true };
  }

  async function api(req: IncomingMessage, res: ServerResponse, url: URL): Promise<unknown> {
    const path = url.pathname.replace(/\/$/, '');
    const method = req.method ?? 'GET';
    const who = await auth.who(req);
    if (method !== 'GET' && who?.kind !== 'admin' && !auth.sameOrigin(req)) throw new HttpError(403, 'cross-site request');

    // ---- sign-in
    if (method === 'GET' && path === '/api/auth/nonce') {
      if (!authLimit.take(`nonce:${clientIp(req)}`)) throw new HttpError(429, 'too many sign-in attempts. Try again shortly.');
      return { nonce: await auth.nonce() };
    }
    if (method === 'POST' && path === '/api/auth/login') {
      if (!authLimit.take(`login:${clientIp(req)}`)) throw new HttpError(429, 'too many sign-in attempts. Try again shortly.');
      const b = await body(req);
      try {
        const { address, cookie } = await auth.login(b.message, b.signature);
        res.setHeader('set-cookie', cookie);
        return { address };
      } catch (e) {
        throw new HttpError(401, (e as Error).message);
      }
    }
    if (method === 'POST' && path === '/api/auth/logout') {
      res.setHeader('set-cookie', await auth.logout(req));
      return { ok: true };
    }
    if (method === 'GET' && path === '/api/me') {
      return {
        address: who?.kind === 'owner' ? who.address : null,
        admin: who?.kind === 'admin',
        chains: Object.values(CHAINS).map((c) => ({ id: c.id, name: c.name, guard: guards[c.id] ?? null, explorer: c.explorer })),
        relayer: chainView.relayerAddress,
        runner: runner.kind,
      };
    }

    // ---- public: exposure report and access requests
    if (method === 'GET' && path === '/api/scan') return scan(req, url);
    if (method === 'POST' && path === '/api/leads') return lead(req);

    if (!who) throw new HttpError(401, 'sign in first');

    if (method === 'GET' && path === '/api/admin/quota') {
      if (who.kind !== 'admin') throw new HttpError(404, 'not found');
      const { rows } = await db.query('select count(*)::int as total from safes');
      return { enrolled: rows[0].total, capacity: deps.maxSafesTotal, quota: sts.quota };
    }
    if (method === 'GET' && path === '/api/admin/leads') {
      if (who.kind !== 'admin') throw new HttpError(404, 'not found');
      return (await db.query('select * from leads order by id desc limit 500')).rows;
    }
    if (method === 'GET' && path === '/api/admin/scans') {
      if (who.kind !== 'admin') throw new HttpError(404, 'not found');
      return (
        await db.query(
          `select chain_id, address, count(*)::int as scans, max(created_at) as last_scanned,
                  (array_agg(report order by created_at desc))[1] -> 'funds' -> 'usd' as usd
           from scans group by chain_id, address order by max(created_at) desc limit 500`,
        )
      ).rows;
    }

    // ---- Safes
    if (method === 'GET' && path === '/api/safes') {
      const { rows } = await db.query(
        `select s.*, (select count(*)::int from transactions t where t.safe_id = s.id and t.status = 'queued') as queued
         from safes s where $1::text is null or $1 = any (s.owners) order by s.id`,
        [who.kind === 'admin' ? null : who.address],
      );
      return rows.map((r) => present(r));
    }

    if (method === 'POST' && path === '/api/safes') {
      if (who.kind === 'owner') {
        if (!enrollWalletLimit.take(`enroll:w:${who.address}`) || !enrollIpLimit.take(`enroll:ip:${clientIp(req)}`)) {
          throw new HttpError(429, 'Too many Safe enrolment attempts. Try again in a few minutes.');
        }
      }
      const b = await body(req);
      const chainId = Number(b.chainId);
      if (!CHAINS[chainId]) throw new HttpError(400, 'unsupported chain');
      if (typeof b.address !== 'string' || !/^0x[0-9a-fA-F]{40}$/.test(b.address)) throw new HttpError(400, 'that is not an address');
      const address = b.address.toLowerCase() as Address;
      const guard = guards[chainId] ?? null;
      const state = await chainView.safeState(chainId, address, guard).catch(() => null);
      if (!state) throw new HttpError(404, `no Safe at that address on ${chain(chainId).name}`);
      if (who.kind === 'owner' && !state.owners.includes(who.address)) {
        throw new HttpError(403, 'your wallet is not an owner of that Safe');
      }
      const creator = who.kind === 'owner' ? who.address : null;
      // Reject at capacity before spending Safe API or Lit requests. Check again under
      // the enrollment lock after the network calls so concurrent users cannot overbook.
      async function checkCapacity(client: Pick<Db, 'query'>) {
        const { rows } = await client.query(
          `select count(*)::int as total, count(*) filter (where created_by = $3)::int as mine,
                  bool_or(chain_id = $1 and address = $2) as enrolled from safes`,
          [chainId, address, creator],
        );
        if (rows[0].enrolled) return;
        if (rows[0].total >= deps.maxSafesTotal) {
          throw new HttpError(429, 'Watch is at capacity. Request access on the pricing page.');
        }
        if (creator && rows[0].mine >= maxSafesPerOwner) {
          throw new HttpError(403, `you can add up to ${maxSafesPerOwner} Safes for now`);
        }
      }
      await checkCapacity(db);
      const info = await sts.info(chainId, address).catch(() => null);
      const template = currentRelease();
      const { cosigner } = await runner.run({ chainId, safe: address, guard, release: template }, { op: 'address' } as any);
      let policy = defaultPolicy(chainId, address);
      const onchainHash = state.guard?.policyHash?.toLowerCase();
      if (
        isEnforcing(state.guard, guard, cosigner, state.blockTimestamp) &&
        onchainHash &&
        !/^0x0{64}$/.test(onchainHash)
      ) {
        const archived = await db
          .query<{ policy: typeof policy }>(
            'select policy from policy_versions where chain_id = $1 and address = $2 and policy_hash = $3',
            [chainId, address, onchainHash],
          )
          .catch(() => ({ rows: [] as { policy: typeof policy }[] }));
        if (archived.rows[0]) policy = archived.rows[0].policy;
      }
      const pHash = policyHash(policy);
      const client = await db.connect();
      let enrolled: SafeRow;
      try {
        await client.query('begin');
        await client.query("select pg_advisory_xact_lock(hashtext('cosigner enrollment'))");
        await checkCapacity(client);
        const { rows } = await client.query<SafeRow>(
          `insert into safes (chain_id, address, label, policy, policy_hash, cosigner, info, owners, created_by, guard, template_sha)
           values ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11)
           on conflict (chain_id, address) do update set info = coalesce(excluded.info, safes.info), owners = excluded.owners returning *`,
          [
            chainId,
            address,
            typeof b.label === 'string' && b.label.trim() ? b.label.trim().slice(0, 80) : null,
            policy,
            pHash,
            cosigner,
            info,
            state.owners,
            creator,
            guard,
            template,
          ],
        );
        enrolled = rows[0]!;
        await client.query('commit');
      } catch (error) {
        await client.query('rollback');
        throw error;
      } finally {
        client.release();
      }
      await archivePolicyVersion(chainId, address, pHash, policy, [onchainHash]);
      if (who.kind === 'owner') {
        track(origin, `wallet:${who.address}`, 'safe_enrolled', {
          chain: chain(chainId).name,
          threshold: state.threshold,
          owners: state.owners.length,
        });
      }
      await worker.pollSafe(enrolled);
      return present((await db.query<SafeRow>('select * from safes where id = $1', [enrolled.id])).rows[0]!);
    }

    const m = path.match(/^\/api\/safes\/(\d+)(?:\/([a-z-]+)(?:\/([a-z-]+))?)?$/);
    if (!m) throw new HttpError(404, 'not found');
    const sub = m[2];
    const verifyLiveOwner = method === 'DELETE' || (method === 'PUT' && (sub === 'policy' || sub === 'settings'));
    const safe = await safeFor(who, m[1]!, verifyLiveOwner);
    const guard = safe.guard;

    if (!sub && method === 'GET') {
      const txs = await db.query(
        `select ${txColumns} from transactions where safe_id = $1 order by (status = 'queued') desc, nonce desc, id desc limit 60`,
        [safe.id],
      );
      const minNonce = safe.nonce ?? 0;
      const queuedInstallNonces = [
        ...new Set(
          txs.rows
            .filter((t: any) => t.status === 'queued' && t.nonce >= minNonce && txTouchesGuardInstall(t.tx, safe.address, guard))
            .map((t: any) => Number(t.nonce)),
        ),
      ].sort((a, b) => a - b);
      if (guard && url.searchParams.get('live') === '1') {
        if (!liveStatusLimit.take(`${safe.id}:${who.kind === 'owner' ? who.address : 'admin'}`)) {
          throw new HttpError(429, 'Too many checks. Try again in a minute.');
        }
        const live = await chainView.safeState(safe.chain_id, safe.address, guard).catch(() => null);
        if (!live) throw new HttpError(503, 'Could not read the guard on-chain. Try again shortly.');
        const current = present(
          {
            ...safe,
            guard_state: live.guard,
            nonce: live.nonce,
            owners: live.owners,
            info: {
              ...safe.info,
              threshold: live.threshold,
              modules: live.modules,
              fallbackHandler: live.fallbackHandler,
              singleton: live.singleton,
              proxyCodeHash: live.proxyCodeHash,
              contractOwners: live.contractOwners,
              unknownOwnerCodes: live.unknownOwnerCodes,
              blockTimestamp: live.blockTimestamp,
              ...(live.version ? { version: live.version } : {}),
            },
          },
          queuedInstallNonces,
        );
        return { ...current, transactions: txs.rows, checkedAt: Date.now() };
      }
      return { ...present(safe, queuedInstallNonces), transactions: txs.rows };
    }

    if (!sub && method === 'DELETE') {
      // Always verify live on-chain guard status before deleting. Fail closed on RPC errors and
      // block deletion while ANY shipped Cosigner guard (v1–v4) remains installed on the Safe.
      const live = await chainView.safeState(safe.chain_id, safe.address, guard).catch((e) => {
        console.error(`delete guard check for ${safe.address} failed:`, sanitizeError(e));
        return null;
      });
      if (!live) {
        throw new HttpError(503, 'Could not verify on-chain guard status. Try again shortly before removing this Safe.');
      }
      const installed = live.guard?.installed?.toLowerCase();
      const cosignerGuardInstalled = (!!guard && installed === guard.toLowerCase()) || isKnownGuard(installed);
      if (cosignerGuardInstalled) {
        throw new HttpError(
          409,
          'A Cosigner guard is still installed on this Safe on-chain. Uninstall and remove the guard from the Safe before stopping monitoring.',
        );
      }
      // Also guard against deleting a Safe while a queued transaction in Safe would install or
      // configure the guard (which would leave it enforcing without monitoring once executed).
      if (url.searchParams.get('ackQueued') !== '1') {
        const dbQueued = await db.query<{ nonce: number; tx: SafeTxJson }>(
          `select nonce, tx from transactions where safe_id = $1 and status = 'queued' and nonce >= $2`,
          [safe.id, live.nonce],
        );
        const stsQueued = await sts.pending(safe.chain_id, safe.address, live.nonce, 30).catch(() => []);
        const candidates: { nonce: number; tx: SafeTxJson }[] = [
          ...dbQueued.rows,
          ...stsQueued.map((p) => ({ nonce: Number(p.tx.nonce), tx: p.tx })),
        ];
        const installNonces = [
          ...new Set(
            candidates.filter((c) => c.nonce >= live.nonce && txTouchesGuardInstall(c.tx, safe.address, guard)).map((c) => c.nonce),
          ),
        ].sort((a, b) => a - b);
        if (installNonces.length > 0) {
          throw new HttpError(
            409,
            `A queued Safe transaction (nonce ${installNonces.map((n) => `#${n}`).join(', ')}) installs or configures the Cosigner guard. Cancel it in Safe before stopping monitoring, or confirm removal anyway.`,
          );
        }
      }
      await db.query('delete from safes where id = $1', [safe.id]);
      return { deleted: true };
    }

    if (sub === 'policy' && method === 'PUT') {
      if (!policySafeLimit.take(`policy:s:${safe.id}`) || (who.kind === 'owner' && !policyWalletLimit.take(`policy:w:${who.address}`))) {
        throw new HttpError(429, 'Too many rule updates. Try again in a few minutes.');
      }
      let policy;
      try {
        policy = validatePolicy(await body(req), safe.chain_id, safe.address);
      } catch (e) {
        throw new HttpError(400, (e as Error).message);
      }
      const hash = policyHash(policy);
      const live = guard ? await chainView.safeState(safe.chain_id, safe.address, guard).catch(() => null) : null;
      const guardState = live ? live.guard : safe.guard_state;
      const enforcing = isEnforcing(guardState, guard, safe.cosigner, live?.blockTimestamp ?? Date.now() / 1000);
      if (enforcing && !live) {
        throw new HttpError(503, 'Could not read live Safe state on-chain to verify this policy change. Try again shortly.');
      }
      // Verify the co-signer can actually evaluate transactions under this policy before saving
      // (catches broken/stale price feeds and outflow windows exceeding the 40-tx history limit).
      if (guard && live) {
        try {
          await verifyCosignerReady(safe, guard, policy, hash, live.nonce, true);
        } catch (e) {
          throw new HttpError(400, sanitizeError(e));
        }
      }
      await archivePolicyVersion(safe.chain_id, safe.address, hash, policy, [
        safe.policy_hash,
        safe.pending_policy_hash,
        guardState?.policyHash,
      ]);
      if (enforcing && hash !== guardState!.policyHash.toLowerCase()) {
        await db.query('update safes set pending_policy = $2, pending_policy_hash = $3 where id = $1', [safe.id, policy, hash]);
      } else {
        await db.query(
          'update safes set policy = $2, policy_hash = $3, pending_policy = null, pending_policy_hash = null where id = $1',
          [safe.id, policy, hash],
        );
      }
      const fresh = (await db.query<SafeRow>('select * from safes where id = $1', [safe.id])).rows[0]!;
      void worker.pollSafe(fresh);
      return present(fresh);
    }

    if (sub === 'pending-policy' && method === 'DELETE') {
      await db.query('update safes set pending_policy = null, pending_policy_hash = null where id = $1', [safe.id]);
      return { ok: true };
    }

    if (sub === 'settings' && method === 'PUT') {
      const b = await body(req);
      const label = typeof b.label === 'string' && b.label.trim() ? b.label.trim().slice(0, 80) : null;
      const hook = b.webhookUrl ? b.webhookUrl : null;
      if (hook !== null && !validWebhook(hook)) throw new HttpError(400, 'alerts need a Slack or Discord webhook URL');
      await db.query(
        `with changed as (
           update safes set label = $2, webhook_url = $3 where id = $1 returning id
         )
         update transactions set alert_due_at = null, alert_failed = false
         where safe_id in (select id from changed) and $3::text is null and alert_due_at is not null`,
        [safe.id, label, hook],
      );
      return { ok: true };
    }

    if (sub === 'test-alert' && method === 'POST') {
      if (!safe.webhook_url) throw new HttpError(400, 'no webhook saved');
      if (!alertLimit.take(`alert:${safe.id}`)) throw new HttpError(429, 'sent several test alerts already. Try again in a few minutes.');
      const delivered = await notify(safe.webhook_url, `Lit Cosigner test alert for ${safe.label ?? safe.address}. Alerts are working.`);
      if (!delivered) throw new HttpError(502, 'the webhook did not accept the message. Check the URL and try again.');
      return { ok: true };
    }

    if (sub === 'check' && method === 'POST') {
      const last = lastCheck.get(safe.id) ?? 0;
      if (Date.now() - last < 10_000) throw new HttpError(429, 'checked a moment ago');
      if (lastCheck.size > 5_000) lastCheck.clear();
      lastCheck.set(safe.id, Date.now());
      await worker.pollSafe(safe);
      return { ok: true };
    }

    if (sub === 'plan' && method === 'GET') {
      if (!guard) throw new HttpError(400, `the guard is not deployed on ${chain(safe.chain_id).name} yet`);
      const kind = m[3] as PlanKind;
      if (!['enable', 'policy', 'exit', 'cancel-exit', 'remove'].includes(kind)) throw new HttpError(404, 'not found');
      // Never rate-limit emergency `exit` downloads; rate-limit expensive preflighted plans so one
      // wallet cannot exhaust Lit Action / Safe Transaction Service quotas shared across customers.
      if (kind !== 'exit') {
        if (!planSafeLimit.take(`plan:s:${safe.id}`) || (who.kind === 'owner' && !planWalletLimit.take(`plan:w:${who.address}`))) {
          throw new HttpError(429, 'Too many plan checks. Wait a moment and try again.');
        }
      }
      const days = Math.min(30, Math.max(1, Math.round(Number(url.searchParams.get('exitDays') ?? 7) || 7)));
      const live = await chainView.safeState(safe.chain_id, safe.address, guard).catch((e) => {
        console.error(`plan(${kind}) live read for ${safe.address} failed:`, sanitizeError(e));
        return null;
      });

      // Exit calldata (scheduleDisable = 0x23dc6d9a) is fixed and safe to emit even during an RPC
      // or preflight outage. Always deliver the file along with an honest preflight status.
      if (kind === 'exit') {
        const { guard: exitGuard, safeForPlan } = targetInstalledGuard(
          live
            ? {
                ...safe,
                guard_state: live.guard,
                info: {
                  ...(safe.info ?? {}),
                  fallbackHandler: live.fallbackHandler,
                  singleton: live.singleton,
                  proxyCodeHash: live.proxyCodeHash,
                  contractOwners: live.contractOwners,
                  unknownOwnerCodes: live.unknownOwnerCodes,
                  blockTimestamp: live.blockTimestamp,
                  ...(live.version ? { version: live.version } : {}),
                },
              }
            : safe,
          live,
          guard,
        );
        const built = plan('exit', safeForPlan, exitGuard, days, live?.blockTimestamp ?? Date.now() / 1000);
        let preflight: PreflightOutcome;
        if (!live) {
          preflight = {
            status: 'unavailable',
            reason: 'Could not reach RPC to verify live Safe state. The exit calldata (scheduleDisable) is fixed and remains valid.',
          };
        } else {
          const gs = safeForPlan.guard_state;
          const activeEnforcing =
            !!gs && gs.cosigner.toLowerCase() !== zeroAddress && (gs.disableAt === 0 || live.blockTimestamp < gs.disableAt);
          if (!activeEnforcing) {
            preflight = { status: 'skipped', reason: 'guard is not currently enforcing on-chain' };
          } else if (gs!.disableAt > 0) {
            preflight = { status: 'skipped', reason: 'exit timer is already running on-chain' };
          } else {
            try {
              await preflightExit(chainView.client(safe.chain_id), safe.address, exitGuard);
              preflight = { status: 'passed' };
            } catch (e) {
              preflight =
                e instanceof PreflightTransportError
                  ? { status: 'unavailable', reason: sanitizeError(e) }
                  : { status: 'failed', reason: sanitizeError(e) };
            }
          }
        }
        return { ...built, preflight };
      }

      if (!live && (kind === 'enable' || kind === 'policy' || kind === 'cancel-exit' || kind === 'remove')) {
        throw new HttpError(503, 'Could not read live Safe state on-chain to verify this transaction safely. Try again shortly.');
      }
      const hydratedSafe: SafeRow = live
        ? {
            ...safe,
            guard_state: live.guard,
            info: {
              ...(safe.info ?? {}),
              fallbackHandler: live.fallbackHandler,
              singleton: live.singleton,
              proxyCodeHash: live.proxyCodeHash,
              contractOwners: live.contractOwners,
              unknownOwnerCodes: live.unknownOwnerCodes,
              blockTimestamp: live.blockTimestamp,
              ...(live.version ? { version: live.version } : {}),
            },
          }
        : safe;
      const { guard: effectiveGuard, safeForPlan } =
        kind === 'remove' ? targetInstalledGuard(hydratedSafe, live, guard) : { guard, safeForPlan: hydratedSafe };

      try {
        const built = plan(kind, safeForPlan, effectiveGuard, days, live?.blockTimestamp ?? Date.now() / 1000);
        if (live) {
          const client = chainView.client(safe.chain_id);
          if (kind === 'enable') {
            await preflightEnable(client, {
              safe: safe.address,
              guard: effectiveGuard,
              state: live,
              cosigner: safe.cosigner,
              policy: safeForPlan.policy,
              policyHash: safeForPlan.policy_hash,
              exitDelayDays: days,
              steps: built.steps,
            });
            // Ignore policy mismatch only if the guard already has an earlier different hash from a
            // previous run (setup/setPolicyHash in this enable batch will update it).
            const priorDifferentHash =
              !!live.guard &&
              live.guard.cosigner.toLowerCase() === safe.cosigner.toLowerCase() &&
              live.guard.policyHash.toLowerCase() !== safeForPlan.policy_hash.toLowerCase();
            await verifyCosignerReady(
              safeForPlan,
              effectiveGuard,
              safeForPlan.policy,
              safeForPlan.policy_hash,
              live.nonce,
              priorDifferentHash,
            );
          } else if (kind === 'policy') {
            if (!safeForPlan.pending_policy || !safeForPlan.pending_policy_hash) {
              throw new Error('no policy change is waiting');
            }
            await verifyCosignerReady(
              safeForPlan,
              effectiveGuard,
              safeForPlan.pending_policy,
              safeForPlan.pending_policy_hash,
              live.nonce,
              true,
            );
          } else if (kind === 'remove') {
            const blockedGate = findBlockedGate(live.fallbackHandler, effectiveGuard);
            await preflightRemove(
              client,
              safe.address,
              effectiveGuard,
              built.steps,
              blockedGate ? blockedGate.restore : zeroAddress,
            );
          }
        }
        return built;
      } catch (e) {
        const msg = sanitizeError(e);
        console.error(`plan(${kind}) for ${safe.address} failed:`, msg);
        throw new HttpError(400, msg);
      }
    }

    throw new HttpError(404, 'not found');
  }

  function send(res: ServerResponse, status: number, value: unknown) {
    res.writeHead(status, { 'content-type': 'application/json', 'cache-control': 'no-store' });
    res.end(JSON.stringify(value));
  }

  return createServer(async (req, res) => {
    res.setHeader('x-content-type-options', 'nosniff');
    res.setHeader('referrer-policy', 'no-referrer');
    if (origin.protocol === 'https:') res.setHeader('strict-transport-security', 'max-age=31536000');
    try {
      let url: URL;
      try {
        url = new URL(req.url ?? '/', 'http://localhost');
      } catch {
        throw new HttpError(400, 'bad request URL');
      }
      if (url.pathname === '/health/watch') {
        await db.query('select 1');
        const status = watchHealth.status();
        return send(res, status.ok ? 200 : 503, status);
      }
      if (url.pathname === '/health') {
        await db.query('select 1');
        return send(res, 200, { ok: true, runner: runner.kind });
      }
      if (url.pathname.startsWith('/api/')) return send(res, 200, await api(req, res, url));
      const file = STATIC[url.pathname.length > 1 ? url.pathname.replace(/\/$/, '') : '/'];
      const head = req.method === 'HEAD';
      if (file && (req.method === 'GET' || head) && existsSync(new URL(file, webDir))) {
        res.writeHead(200, {
          'content-type': TYPES[file.split('.').pop()!]!,
          'cache-control': 'no-cache',
          'content-security-policy': CSP,
          'x-frame-options': 'DENY',
        });
        return res.end(head ? undefined : readFileSync(new URL(file, webDir)));
      }
      throw new HttpError(404, 'not found');
    } catch (e) {
      if (e instanceof HttpError) return send(res, e.status, { error: e.message });
      console.error('unhandled server error:', sanitizeError(e, 500));
      send(res, 500, { error: 'something went wrong on our side' });
    }
  });
}
