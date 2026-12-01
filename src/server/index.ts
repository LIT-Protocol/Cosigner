import { timingSafeEqual } from 'node:crypto';
import { createServer, type IncomingMessage, type ServerResponse } from 'node:http';
import { runnerFromEnv } from '../action/runner.js';
import { CHAINS } from '../chains.js';
import { policyHash } from '../policy/canonical.js';
import { defaultPolicy } from '../policy/defaults.js';
import type { Address } from '../policy/types.js';
import { validatePolicy } from '../policy/validate.js';
import { SafeService } from '../safe/sts.js';
import { connect, migrate } from './db.js';
import { Worker, type SafeRow } from './worker.js';

const env = process.env;
const need = (k: string) => env[k] || (() => { throw new Error(`${k} is required`); })();

const db = connect(need('DATABASE_URL'));
const adminToken = need('ADMIN_TOKEN');
const sts = new SafeService(env.SAFE_API_KEY);
const runner = runnerFromEnv();
const pollSeconds = Number(env.POLL_SECONDS ?? 60);
const worker = new Worker(db, sts, runner, {
  rpc: { alchemy: env.ALCHEMY_API_KEY, infura: env.INFURA_API_KEY },
  guards: Object.fromEntries(
    Object.keys(CHAINS).map((id) => [Number(id), (env[`GUARD_ADDRESS_${id}`] as Address | undefined) ?? null]),
  ),
  recheckSeconds: Number(env.RECHECK_SECONDS ?? 900),
});

class HttpError extends Error {
  constructor(public status: number, message: string) {
    super(message);
  }
}

function authorized(req: IncomingMessage): boolean {
  const got = Buffer.from((req.headers.authorization ?? '').replace(/^Bearer /, ''));
  const want = Buffer.from(adminToken);
  return got.length === want.length && timingSafeEqual(got, want);
}

async function body(req: IncomingMessage): Promise<any> {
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

async function safeById(id: string): Promise<SafeRow> {
  if (!/^\d+$/.test(id)) throw new HttpError(404, 'not found');
  const { rows } = await db.query<SafeRow>('select * from safes where id = $1', [id]);
  if (!rows[0]) throw new HttpError(404, 'not found');
  return rows[0];
}

const txColumns = `id, safe_tx_hash, nonce, tx, proposed_at, confirmations, status, execution_tx, decision,
  result, evaluated_at, eval_error`;

async function route(req: IncomingMessage, url: URL): Promise<unknown> {
  const path = url.pathname.replace(/\/$/, '');
  const m = (re: RegExp) => path.match(re);
  let g: RegExpMatchArray | null;

  if (req.method === 'GET' && path === '/api/safes') {
    return (
      await db.query(
        `select s.id, s.chain_id, s.address, s.label, s.cosigner, s.policy_hash, s.polled_at, s.poll_error, s.info,
                (select count(*)::int from transactions t where t.safe_id = s.id and t.status = 'queued') as queued
         from safes s order by s.id`,
      )
    ).rows;
  }

  if (req.method === 'POST' && path === '/api/safes') {
    const b = await body(req);
    const chainId = Number(b.chainId);
    if (!CHAINS[chainId]) throw new HttpError(400, 'unsupported chain');
    if (typeof b.address !== 'string' || !/^0x[0-9a-fA-F]{40}$/.test(b.address)) throw new HttpError(400, 'bad address');
    const info = await sts.info(chainId, b.address);
    if (!info) throw new HttpError(404, 'no Safe at that address on that chain');
    const address = b.address.toLowerCase() as Address;
    const policy = defaultPolicy(chainId, address);
    const { cosigner } = await runner.run({ chainId, safe: address, guard: worker.guardFor(chainId) }, { op: 'address' } as any);
    const { rows } = await db.query<SafeRow>(
      `insert into safes (chain_id, address, label, policy, policy_hash, cosigner, info)
       values ($1, $2, $3, $4, $5, $6, $7)
       on conflict (chain_id, address) do update set info = excluded.info returning *`,
      [chainId, address, typeof b.label === 'string' ? b.label.slice(0, 80) : null, policy, policyHash(policy), cosigner, info],
    );
    void worker.pollSafe(rows[0]!);
    return rows[0];
  }

  if ((g = m(/^\/api\/safes\/(\d+)$/)) && req.method === 'GET') {
    const safe = await safeById(g[1]!);
    const txs = await db.query(`select ${txColumns} from transactions where safe_id = $1 order by nonce desc, id desc limit 100`, [safe.id]);
    return { ...safe, transactions: txs.rows };
  }

  if ((g = m(/^\/api\/safes\/(\d+)$/)) && req.method === 'DELETE') {
    const safe = await safeById(g[1]!);
    await db.query('delete from safes where id = $1', [safe.id]);
    return { deleted: true };
  }

  if ((g = m(/^\/api\/safes\/(\d+)\/policy$/)) && req.method === 'PUT') {
    const safe = await safeById(g[1]!);
    let policy;
    try {
      policy = validatePolicy(await body(req), safe.chain_id, safe.address);
    } catch (e) {
      throw new HttpError(400, (e as Error).message);
    }
    const { rows } = await db.query<SafeRow>('update safes set policy = $2, policy_hash = $3 where id = $1 returning *', [
      safe.id,
      policy,
      policyHash(policy),
    ]);
    void worker.pollSafe(rows[0]!);
    return rows[0];
  }

  if ((g = m(/^\/api\/safes\/(\d+)\/check$/)) && req.method === 'POST') {
    const safe = await safeById(g[1]!);
    await worker.pollSafe(safe);
    return route({ method: 'GET' } as IncomingMessage, new URL(`/api/safes/${safe.id}`, url));
  }

  throw new HttpError(404, 'not found');
}

function send(res: ServerResponse, status: number, value: unknown) {
  res.writeHead(status, { 'content-type': 'application/json', 'cache-control': 'no-store' });
  res.end(JSON.stringify(value));
}

const server = createServer(async (req, res) => {
  const url = new URL(req.url ?? '/', 'http://localhost');
  try {
    if (url.pathname === '/health') return send(res, 200, { ok: true, runner: runner.kind });
    if (!url.pathname.startsWith('/api/')) throw new HttpError(404, 'not found');
    if (!authorized(req)) throw new HttpError(401, 'unauthorized');
    send(res, 200, await route(req, url));
  } catch (e) {
    if (e instanceof HttpError) return send(res, e.status, { error: e.message });
    console.error(e);
    send(res, 500, { error: 'internal error' });
  }
});

await migrate(db);
const port = Number(env.PORT ?? 8080);
server.listen(port, () => console.log(`cosigner listening on :${port}, runner ${runner.kind}, polling every ${pollSeconds}s`));
if (runner.kind === 'local') console.warn('LIT_USAGE_API_KEY is not set: running the action locally with a NON-SECRET development key.');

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
