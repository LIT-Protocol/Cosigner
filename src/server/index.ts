import { existsSync, readFileSync } from 'node:fs';
import { createServer, type IncomingMessage, type ServerResponse } from 'node:http';
import { currentRelease, runnerFromEnv } from '../action/runner.js';
import { CHAINS, chain } from '../chains.js';
import { policyHash } from '../policy/canonical.js';
import { defaultPolicy } from '../policy/defaults.js';
import type { Address, Hex } from '../policy/types.js';
import { validatePolicy } from '../policy/validate.js';
import { SafeService } from '../safe/sts.js';
import { Auth, type Who } from './auth.js';
import { track } from './analytics.js';
import { connect, migrate } from './db.js';
import { signatureState } from './gates.js';
import { clientIp, RateLimit } from './limit.js';
import { notify, validWebhook } from './notify.js';
import { isEnforcing, Onchain } from './onchain.js';
import { plan, type PlanKind } from './plans.js';
import { findSafe, HISTORY_LIMIT, scanSafe, type ScanReport } from './scan.js';
import { configuredSafes, WatchHealth } from './watch-health.js';
import { Worker, type SafeRow } from './worker.js';

const env = process.env;
const need = (k: string) => env[k] || (() => { throw new Error(`${k} is required`); })();

const posInt = (raw: string | undefined, fallback: number, min = 1) => {
  const n = Number(raw);
  return Number.isFinite(n) && n >= min ? Math.floor(n) : fallback;
};

const port = posInt(env.PORT, 8080);
const origin = new URL(env.PUBLIC_ORIGIN ?? `http://localhost:${port}`);
const db = connect(need('DATABASE_URL'));
const auth = new Auth(db, need('ADMIN_TOKEN'), origin);
const sts = new SafeService(env.SAFE_API_KEY);
const runner = runnerFromEnv();
const chainView = new Onchain(need('ALCHEMY_API_KEY'), env.RELAYER_PRIVATE_KEY as Hex | undefined);
const pollSeconds = posInt(env.POLL_SECONDS, 300, 5);
const monitorSafes = configuredSafes(env.WATCH_MONITOR_SAFE);
if (monitorSafes.size > 1) throw new Error('WATCH_MONITOR_SAFE takes one Safe');
const watchHealth = new WatchHealth([...monitorSafes][0] ?? '', pollSeconds);
const guards: Record<number, Address | null> = Object.fromEntries(
  Object.values(CHAINS).map((c) => [c.id, ((env[`GUARD_ADDRESS_${c.id}`] as Address | undefined) ?? c.guard)?.toLowerCase() as Address | null ?? null]),
);
const worker = new Worker(db, sts, runner, chainView, {
  rpc: { alchemy: env.ALCHEMY_API_KEY, infura: env.INFURA_API_KEY },
  recheckSeconds: posInt(env.RECHECK_SECONDS, 900, 30),
  publicOrigin: origin.origin,
  watchHealth,
});
const MAX_SAFES_PER_OWNER = posInt(env.MAX_SAFES_PER_OWNER, 5);
/** Fresh exposure reports per day. Each costs one Safe Transaction Service request. */
const SCAN_DAILY_LIMIT = posInt(env.SCAN_DAILY_LIMIT, 300, 0);
const SCAN_CACHE_MINUTES = 60;
const scanLimit = new RateLimit(12, 10 * 60_000);
const leadLimit = new RateLimit(5, 60 * 60_000);
const authLimit = new RateLimit(30, 10 * 60_000);
const alertLimit = new RateLimit(5, 10 * 60_000);
const leadsWebhook = validWebhook(env.LEADS_WEBHOOK_URL) ? env.LEADS_WEBHOOK_URL : null;

class HttpError extends Error {
  constructor(public status: number, message: string) {
    super(message);
  }
}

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

async function safeFor(who: Who, id: string, verifyLiveOwner = false): Promise<SafeRow> {
  const { rows } = await db.query<SafeRow>('select * from safes where id = $1', [id]);
  // The same answer whether the Safe is missing or not yours.
  if (!rows[0] || !canSee(who, rows[0])) throw new HttpError(404, 'not found');
  const safe = rows[0];
  if (verifyLiveOwner && who?.kind === 'owner') {
    const liveOwners = await chainView.owners(safe.chain_id, safe.address).catch(() => null);
    if (liveOwners) {
      if (liveOwners.length !== safe.owners.length || liveOwners.some((o, i) => o !== safe.owners[i])) {
        await db.query('update safes set owners = $2 where id = $1', [safe.id, liveOwners]);
        safe.owners = liveOwners;
      }
      if (!liveOwners.includes(who.address)) throw new HttpError(404, 'not found');
    }
  }
  return safe;
}

/** What the dashboard shows for one Safe. */
function present(safe: SafeRow & { polled_at?: Date; poll_error?: string; queued?: number }) {
  const guard = safe.guard;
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
    modules: safe.info?.modules ?? [],
    nonce: safe.nonce,
    guard,
    guardState: safe.guard_state,
    pollStale: !safe.polled_at || Date.now() - safe.polled_at.getTime() > 3 * pollSeconds * 1000,
    enforcing: isEnforcing(safe.guard_state, guard, safe.cosigner),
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

const txColumns = `id, safe_tx_hash, nonce, tx, proposed_at, confirmations, status, execution_tx, decision,
  result, evaluated_at, eval_error, approval_tx, approval_error`;
const liveStatusLimit = new RateLimit(30, 60_000);
const lastCheck = new Map<number, number>();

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
    return rows.map(present);
  }

  if (method === 'POST' && path === '/api/safes') {
    const b = await body(req);
    const chainId = Number(b.chainId);
    if (!CHAINS[chainId]) throw new HttpError(400, 'unsupported chain');
    if (typeof b.address !== 'string' || !/^0x[0-9a-fA-F]{40}$/.test(b.address)) throw new HttpError(400, 'that is not an address');
    const address = b.address.toLowerCase() as Address;
    const guard = guards[chainId] ?? null;
    const state = await chainView.safeState(chainId, address, guard).catch(() => null);
    if (!state) throw new HttpError(404, `no Safe at that address on ${chain(chainId).name}`);
    if (who.kind === 'owner') {
      if (!state.owners.includes(who.address)) throw new HttpError(403, 'your wallet is not an owner of that Safe');
      const existing = await db.query('select 1 from safes where chain_id = $1 and address = $2', [chainId, address]);
      if (!existing.rowCount) {
        const mine = await db.query('select count(*)::int as n from safes where created_by = $1', [who.address]);
        if (mine.rows[0].n >= MAX_SAFES_PER_OWNER) throw new HttpError(403, `you can add up to ${MAX_SAFES_PER_OWNER} Safes for now`);
      }
    }
    const info = await sts.info(chainId, address).catch(() => null);
    const policy = defaultPolicy(chainId, address);
    const template = currentRelease();
    const { cosigner } = await runner.run({ chainId, safe: address, guard, release: template }, { op: 'address' } as any);
    const { rows } = await db.query<SafeRow>(
      `insert into safes (chain_id, address, label, policy, policy_hash, cosigner, info, owners, created_by, guard, template_sha)
       values ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11)
       on conflict (chain_id, address) do update set info = coalesce(excluded.info, safes.info), owners = excluded.owners returning *`,
      [
        chainId,
        address,
        typeof b.label === 'string' && b.label.trim() ? b.label.trim().slice(0, 80) : null,
        policy,
        policyHash(policy),
        cosigner,
        info,
        state.owners,
        who.kind === 'owner' ? who.address : null,
        guard,
        template,
      ],
    );
    if (who.kind === 'owner') track(origin, `wallet:${who.address}`, 'safe_enrolled', { chain: chain(chainId).name, threshold: state.threshold, owners: state.owners.length });
    await worker.pollSafe(rows[0]!);
    return present((await db.query<SafeRow>('select * from safes where id = $1', [rows[0]!.id])).rows[0]!);
  }

  const m = path.match(/^\/api\/safes\/(\d+)(?:\/([a-z-]+)(?:\/([a-z-]+))?)?$/);
  if (!m) throw new HttpError(404, 'not found');
  const sub = m[2];
  const verifyLiveOwner =
    method === 'DELETE' || (method === 'PUT' && (sub === 'policy' || sub === 'settings'));
  const safe = await safeFor(who, m[1]!, verifyLiveOwner);
  const guard = safe.guard;

  if (!sub && method === 'GET') {
    const txs = await db.query(`select ${txColumns} from transactions where safe_id = $1 order by (status = 'queued') desc, nonce desc, id desc limit 60`, [safe.id]);
    if (guard && url.searchParams.get('live') === '1') {
      // The guide needs the installation and exit state even while the transaction worker
      // is between polls. Leave its persisted generation and approval bookkeeping alone.
      if (!liveStatusLimit.take(`${safe.id}:${who.kind === 'owner' ? who.address : 'admin'}`)) {
        throw new HttpError(429, 'Too many checks. Try again in a minute.');
      }
      const live = await chainView.safeState(safe.chain_id, safe.address, guard).catch(() => null);
      if (!live) throw new HttpError(503, 'Could not read the guard on-chain. Try again shortly.');
      const current = present({
        ...safe, guard_state: live.guard, nonce: live.nonce, owners: live.owners,
        info: { ...safe.info, threshold: live.threshold, modules: live.modules, fallbackHandler: live.fallbackHandler },
      });
      return { ...current, transactions: txs.rows, checkedAt: Date.now() };
    }
    return { ...present(safe), transactions: txs.rows };
  }

  if (!sub && method === 'DELETE') {
    await db.query('delete from safes where id = $1', [safe.id]);
    return { deleted: true };
  }

  if (sub === 'policy' && method === 'PUT') {
    let policy;
    try {
      policy = validatePolicy(await body(req), safe.chain_id, safe.address);
    } catch (e) {
      throw new HttpError(400, (e as Error).message);
    }
    const hash = policyHash(policy);
    // Once enforcement is active on-chain, the policy in force is whatever hash is registered on
    // the guard. A new one waits until the Safe registers it.
    const live = guard ? await chainView.safeState(safe.chain_id, safe.address, guard).catch(() => null) : null;
    const guardState = live ? live.guard : safe.guard_state;
    const enforcing = isEnforcing(guardState, guard, safe.cosigner);
    if (enforcing && hash !== guardState!.policyHash.toLowerCase()) {
      await db.query('update safes set pending_policy = $2, pending_policy_hash = $3 where id = $1', [safe.id, policy, hash]);
    } else {
      await db.query('update safes set policy = $2, policy_hash = $3, pending_policy = null, pending_policy_hash = null where id = $1', [safe.id, policy, hash]);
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
    await db.query('update safes set label = $2, webhook_url = $3 where id = $1', [safe.id, label, hook]);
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
    const days = Math.min(30, Math.max(1, Math.round(Number(url.searchParams.get('exitDays') ?? 7) || 7)));
    const live = await chainView.safeState(safe.chain_id, safe.address, guard).catch(() => null);
    const freshSafe: SafeRow = live
      ? { ...safe, guard_state: live.guard, info: { ...(safe.info ?? {}), fallbackHandler: live.fallbackHandler } }
      : safe;
    try {
      return plan(kind, freshSafe, guard, days);
    } catch (e) {
      throw new HttpError(400, (e as Error).message);
    }
  }

  throw new HttpError(404, 'not found');
}

/** Accepts an address, Safe's `base:0x…` form, or a Safe{Wallet} link. */
function parseSafeRef(raw: string): { address: Address; chainId: number | null } | null {
  const m = raw.match(/(?:\b(eth|base|arb1):)?(0x[0-9a-fA-F]{40})(?![0-9a-fA-F])/);
  if (!m) return null;
  const byPrefix = m[1] ? Object.values(CHAINS).find((c) => c.safeSlug === m[1]) : undefined;
  return { address: m[2]!.toLowerCase() as Address, chainId: byPrefix?.id ?? null };
}

async function scan(req: IncomingMessage, url: URL): Promise<ScanReport & { alsoOn: { id: number; name: string }[] }> {
  const ref = parseSafeRef((url.searchParams.get('safe') ?? '').slice(0, 300));
  if (!ref) throw new HttpError(400, 'paste a Safe address, like 0x… or base:0x…');
  const asked = Number(url.searchParams.get('chainId')) || ref.chainId;
  if (asked && !CHAINS[asked]) throw new HttpError(400, 'unsupported chain');
  if (!scanLimit.take(clientIp(req))) throw new HttpError(429, 'that is a lot of reports. Try again in a few minutes.');

  const on = await findSafe((id) => chainView.client(id), ref.address);
  const chainId = asked && on.includes(asked) ? asked : !asked ? on[0] : undefined;
  if (!chainId) {
    const where = asked ? chain(asked).name : Object.values(CHAINS).map((c) => c.name).join(', ');
    throw new HttpError(404, on.length ? `that Safe is on ${on.map((id) => chain(id).name).join(' and ')}, not ${where}` : `no Safe at that address on ${where}`);
  }
  const alsoOn = on.filter((id) => id !== chainId).map((id) => ({ id, name: chain(id).name }));

  const cached = await db.query<{ report: ScanReport }>(
    `select report from scans where chain_id = $1 and address = $2 and created_at > now() - interval '${SCAN_CACHE_MINUTES} minutes' order by created_at desc limit 1`,
    [chainId, ref.address],
  );
  if (cached.rows[0]) return { ...cached.rows[0].report, alsoOn };

  const today = await db.query(`select count(*)::int as n from scans where created_at > now() - interval '1 day' and report -> 'history' is not null`);
  const overQuota = today.rows[0].n >= SCAN_DAILY_LIMIT;
  const report = await scanSafe(chainView.client(chainId), chainId, ref.address, guards[chainId] ?? null, () => {
    // Over the daily budget, the report is still given, without the history section.
    if (overQuota) throw new Error('history budget spent');
    return sts.recentExecuted(chainId, ref.address, HISTORY_LIMIT);
  });
  if (!report) throw new HttpError(404, `no Safe at that address on ${chain(chainId).name}`);
  // Only cache complete reports so a temporary Safe API error or quota pause does not poison the cache.
  if (report.history !== null) {
    await db.query('insert into scans (chain_id, address, report) values ($1, $2, $3)', [chainId, ref.address, JSON.stringify(report)]);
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
  const plan = text(b.plan, 40);
  const note = text(b.note, 1000);
  await db.query('insert into leads (email, plan, chain_id, safe, note) values ($1, $2, $3, $4, $5)', [email, plan, chainId, ref?.address ?? null, note]);
  if (leadsWebhook) {
    void notify(leadsWebhook, [`*Cosigner access request*: ${email}`, plan && `Plan: ${plan}`, ref && `Safe: ${ref.address}${chainId ? ` (${chain(chainId).name})` : ''}`, note && `Note: ${note}`].filter(Boolean).join('\n'));
  }
  return { ok: true };
}

// ---- static files
const webDir = new URL('../../dist/web/', import.meta.url);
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
const TYPES: Record<string, string> = { html: 'text/html; charset=utf-8', js: 'text/javascript; charset=utf-8', css: 'text/css; charset=utf-8', svg: 'image/svg+xml', png: 'image/png' };
const CSP = "default-src 'self'; style-src 'self' https://fonts.googleapis.com; font-src https://fonts.gstatic.com; img-src 'self' data:; connect-src 'self' https://us.i.posthog.com; frame-ancestors 'none'; base-uri 'none'; form-action 'self'";

function send(res: ServerResponse, status: number, value: unknown) {
  res.writeHead(status, { 'content-type': 'application/json', 'cache-control': 'no-store' });
  res.end(JSON.stringify(value));
}

const server = createServer(async (req, res) => {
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
      // Uptime monitors and link previews ask with HEAD.
      return res.end(head ? undefined : readFileSync(new URL(file, webDir)));
    }
    throw new HttpError(404, 'not found');
  } catch (e) {
    if (e instanceof HttpError) return send(res, e.status, { error: e.message });
    console.error(e);
    send(res, 500, { error: 'something went wrong on our side' });
  }
});

await migrate(db);
server.listen(port, () => console.log(`cosigner on :${port} (${origin.origin}), runner ${runner.kind}, polling every ${pollSeconds}s`));
if (runner.kind === 'local') console.warn('LIT_USAGE_API_KEY is not set: running the action locally with a NON-SECRET development key.');
if (!chainView.relayerAddress) console.warn('RELAYER_PRIVATE_KEY is not set: approvals will be issued but not posted on-chain.');

let stopping = false;
(async () => {
  while (!stopping) {
    await worker.pollAll().catch((e) => console.error('poll failed:', e));
    await new Promise((r) => setTimeout(r, pollSeconds * 1000));
  }
})();
for (const sig of ['SIGINT', 'SIGTERM'] as const) {
  process.on(sig, () => {
    stopping = true;
    server.close();
    void db.end().finally(() => process.exit(0));
  });
}
