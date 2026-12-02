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
import { connect, migrate } from './db.js';
import { notify, validWebhook } from './notify.js';
import { isEnforcing, Onchain } from './onchain.js';
import { plan, type PlanKind } from './plans.js';
import { Worker, type SafeRow } from './worker.js';

const env = process.env;
const need = (k: string) => env[k] || (() => { throw new Error(`${k} is required`); })();

const port = Number(env.PORT ?? 8080);
const origin = new URL(env.PUBLIC_ORIGIN ?? `http://localhost:${port}`);
const db = connect(need('DATABASE_URL'));
const auth = new Auth(db, need('ADMIN_TOKEN'), origin);
const sts = new SafeService(env.SAFE_API_KEY);
const runner = runnerFromEnv();
const chainView = new Onchain(need('ALCHEMY_API_KEY'), env.RELAYER_PRIVATE_KEY as Hex | undefined);
const pollSeconds = Number(env.POLL_SECONDS ?? 60);
const guards: Record<number, Address | null> = Object.fromEntries(
  Object.values(CHAINS).map((c) => [c.id, ((env[`GUARD_ADDRESS_${c.id}`] as Address | undefined) ?? c.guard)?.toLowerCase() as Address | null ?? null]),
);
const worker = new Worker(db, sts, runner, chainView, {
  rpc: { alchemy: env.ALCHEMY_API_KEY, infura: env.INFURA_API_KEY },
  recheckSeconds: Number(env.RECHECK_SECONDS ?? 900),
  publicOrigin: origin.origin,
});
const MAX_SAFES_PER_OWNER = Number(env.MAX_SAFES_PER_OWNER ?? 5);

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

async function safeFor(who: Who, id: string): Promise<SafeRow> {
  const { rows } = await db.query<SafeRow>('select * from safes where id = $1', [id]);
  // The same answer whether the Safe is missing or not yours.
  if (!rows[0] || !canSee(who, rows[0])) throw new HttpError(404, 'not found');
  return rows[0];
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
    enforcing: isEnforcing(safe.guard_state, guard, safe.cosigner),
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
const lastCheck = new Map<number, number>();

async function api(req: IncomingMessage, res: ServerResponse, url: URL): Promise<unknown> {
  const path = url.pathname.replace(/\/$/, '');
  const method = req.method ?? 'GET';
  const who = await auth.who(req);
  if (method !== 'GET' && who?.kind !== 'admin' && !auth.sameOrigin(req)) throw new HttpError(403, 'cross-site request');

  // ---- sign-in
  if (method === 'GET' && path === '/api/auth/nonce') return { nonce: await auth.nonce() };
  if (method === 'POST' && path === '/api/auth/login') {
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

  if (!who) throw new HttpError(401, 'sign in first');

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
      const mine = await db.query('select count(*)::int as n from safes where created_by = $1', [who.address]);
      if (mine.rows[0].n >= MAX_SAFES_PER_OWNER) throw new HttpError(403, `you can add up to ${MAX_SAFES_PER_OWNER} Safes for now`);
    }
    const info = await sts.info(chainId, address).catch(() => null);
    const policy = defaultPolicy(chainId, address);
    const template = currentRelease();
    const { cosigner } = await runner.run({ chainId, safe: address, guard, release: template }, { op: 'address' } as any);
    const { rows } = await db.query<SafeRow>(
      `insert into safes (chain_id, address, label, policy, policy_hash, cosigner, info, owners, created_by, guard, template_sha)
       values ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11)
       on conflict (chain_id, address) do update set info = excluded.info, owners = excluded.owners returning *`,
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
    await worker.pollSafe(rows[0]!);
    return present((await db.query<SafeRow>('select * from safes where id = $1', [rows[0]!.id])).rows[0]!);
  }

  const m = path.match(/^\/api\/safes\/(\d+)(?:\/([a-z-]+)(?:\/([a-z-]+))?)?$/);
  if (!m) throw new HttpError(404, 'not found');
  const safe = await safeFor(who, m[1]!);
  const sub = m[2];
  const guard = safe.guard;

  if (!sub && method === 'GET') {
    const txs = await db.query(`select ${txColumns} from transactions where safe_id = $1 order by (status = 'queued') desc, nonce desc, id desc limit 60`, [safe.id]);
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
    // Once the guard names this co-signer, the policy in force is whatever hash is on-chain.
    // A new one waits until the Safe registers it.
    const bound = safe.guard_state?.cosigner === safe.cosigner;
    if (bound && hash !== safe.guard_state!.policyHash.toLowerCase()) {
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
    await notify(safe.webhook_url, `Lit Cosigner test alert for ${safe.label ?? safe.address}. Alerts are working.`);
    return { ok: true };
  }

  if (sub === 'check' && method === 'POST') {
    const last = lastCheck.get(safe.id) ?? 0;
    if (Date.now() - last < 10_000) throw new HttpError(429, 'checked a moment ago');
    lastCheck.set(safe.id, Date.now());
    await worker.pollSafe(safe);
    return { ok: true };
  }

  if (sub === 'plan' && method === 'GET') {
    if (!guard) throw new HttpError(400, `the guard is not deployed on ${chain(safe.chain_id).name} yet`);
    const kind = m[3] as PlanKind;
    if (!['enable', 'policy', 'exit', 'cancel-exit', 'remove'].includes(kind)) throw new HttpError(404, 'not found');
    const days = Math.min(30, Math.max(1, Number(url.searchParams.get('exitDays') ?? 7) || 7));
    try {
      return plan(kind, safe, guard, days);
    } catch (e) {
      throw new HttpError(400, (e as Error).message);
    }
  }

  throw new HttpError(404, 'not found');
}

// ---- static files
const webDir = new URL('../../dist/web/', import.meta.url);
const STATIC: Record<string, string> = {
  '/': 'index.html',
  '/app.js': 'app.js',
  '/style.css': 'style.css',
  '/favicon.svg': 'favicon.svg',
};
const TYPES: Record<string, string> = { html: 'text/html; charset=utf-8', js: 'text/javascript; charset=utf-8', css: 'text/css; charset=utf-8', svg: 'image/svg+xml' };
const CSP = "default-src 'self'; style-src 'self' https://fonts.googleapis.com; font-src https://fonts.gstatic.com; img-src 'self' data:; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'";

function send(res: ServerResponse, status: number, value: unknown) {
  res.writeHead(status, { 'content-type': 'application/json', 'cache-control': 'no-store' });
  res.end(JSON.stringify(value));
}

const server = createServer(async (req, res) => {
  const url = new URL(req.url ?? '/', 'http://localhost');
  res.setHeader('x-content-type-options', 'nosniff');
  res.setHeader('referrer-policy', 'no-referrer');
  if (origin.protocol === 'https:') res.setHeader('strict-transport-security', 'max-age=31536000');
  try {
    if (url.pathname === '/health') {
      await db.query('select 1');
      return send(res, 200, { ok: true, runner: runner.kind });
    }
    if (url.pathname.startsWith('/api/')) return send(res, 200, await api(req, res, url));
    const file = STATIC[url.pathname];
    if (file && req.method === 'GET' && existsSync(new URL(file, webDir))) {
      res.writeHead(200, {
        'content-type': TYPES[file.split('.').pop()!]!,
        'cache-control': 'no-cache',
        'content-security-policy': CSP,
        'x-frame-options': 'DENY',
      });
      return res.end(readFileSync(new URL(file, webDir)));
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
