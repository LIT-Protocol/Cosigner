import { runnerFromEnv } from '../action/runner.js';
import { CHAINS } from '../chains.js';
import type { Address, Hex } from '../policy/types.js';
import { SafeService } from '../safe/sts.js';
import { createCosignerServer } from './app.js';
import { Auth } from './auth.js';
import { connect, migrate } from './db.js';
import { notify, validWebhook } from './notify.js';
import { Onchain } from './onchain.js';
import { sanitizeError } from './sanitize.js';
import { configuredSafes, WatchHealth } from './watch-health.js';
import { Worker } from './worker.js';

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
const alchemyKey = need('ALCHEMY_API_KEY');
if (env.NODE_ENV === 'production' && !env.INFURA_API_KEY) {
  throw new Error('Production requires INFURA_API_KEY (co-signer needs 2 RPC providers)');
}
const chainView = new Onchain(alchemyKey, env.RELAYER_PRIVATE_KEY as Hex | undefined);
const pollSeconds = posInt(env.POLL_SECONDS, 300, 5);
const monitorSafes = configuredSafes(env.WATCH_MONITOR_SAFE);
if (monitorSafes.size > 1) throw new Error('WATCH_MONITOR_SAFE takes one Safe');
const watchHealth = new WatchHealth([...monitorSafes][0] ?? '', pollSeconds);
const guards: Record<number, Address | null> = Object.fromEntries(
  Object.values(CHAINS).map((c) => {
    const raw = env[`GUARD_ADDRESS_${c.id}`] ?? c.guard;
    if (!raw) return [c.id, null];
    if (!/^0x[0-9a-fA-F]{40}$/.test(raw) || /^0x0{40}$/.test(raw)) {
      throw new Error(`Invalid GUARD_ADDRESS_${c.id}: ${raw}`);
    }
    return [c.id, raw.toLowerCase() as Address];
  }),
);
const rpc = { alchemy: alchemyKey, infura: env.INFURA_API_KEY };
const worker = new Worker(db, sts, runner, chainView, {
  rpc,
  recheckSeconds: posInt(env.RECHECK_SECONDS, 900, 30),
  publicOrigin: origin.origin,
  watchHealth,
});
const maxSafesPerOwner = posInt(env.MAX_SAFES_PER_OWNER, 5);
const scanDailyLimit = posInt(env.SCAN_DAILY_LIMIT, 300, 0);
const leadsWebhook = validWebhook(env.LEADS_WEBHOOK_URL) ? env.LEADS_WEBHOOK_URL : null;
const opsWebhook = validWebhook(env.OPS_WEBHOOK_URL) ? env.OPS_WEBHOOK_URL : leadsWebhook;

sts.onQuotaWarning = ({ limit, remaining, resetsAt }) => {
  const message = `Cosigner Safe API quota is low. ${remaining} of ${limit} requests left until ${new Date(resetsAt).toISOString()}.`;
  console.warn(message);
  if (opsWebhook) void notify(opsWebhook, message);
};

const server = createCosignerServer({
  db,
  auth,
  sts,
  runner,
  chainView,
  worker,
  origin,
  guards,
  rpc,
  pollSeconds,
  maxSafesPerOwner,
  maxSafesTotal: posInt(env.MAX_SAFES_TOTAL, 4, 0),
  scanDailyLimit,
  leadsWebhook,
  watchHealth,
});

const RELAYER_MIN_WEI = 5_000_000_000_000_000n; // 0.005 ETH
const RELAYER_CHECK_INTERVAL_MS = 60 * 60_000;
let lastRelayerCheckAt = 0;

async function checkRelayerBalances() {
  if (!chainView.relayerAddress) return;
  const now = Date.now();
  if (now - lastRelayerCheckAt < RELAYER_CHECK_INTERVAL_MS) return;
  lastRelayerCheckAt = now;
  const low: string[] = [];
  await Promise.all(
    Object.values(CHAINS)
      .filter((c) => guards[c.id])
      .map(async (c) => {
        const bal = await chainView.relayerBalance(c.id).catch(() => null);
        if (bal !== null && bal < RELAYER_MIN_WEI) {
          const msg = `relayer ${chainView.relayerAddress} has low balance on ${c.name}: ${bal} wei`;
          console.warn(`WARNING: ${msg}`);
          low.push(msg);
        }
      }),
  );
  if (low.length && opsWebhook) {
    void notify(opsWebhook, `*Cosigner relayer low gas alert*\n${low.join('\n')}`);
  }
}

await migrate(db);
server.listen(port, () => console.log(`cosigner on :${port} (${origin.origin}), runner ${runner.kind}, polling every ${pollSeconds}s`));
if (runner.kind === 'local') console.warn('LIT_USAGE_API_KEY is not set: running the action locally with a NON-SECRET development key.');
if (!env.INFURA_API_KEY) {
  console.warn('WARNING: INFURA_API_KEY is not set: co-signer requires 2 RPC providers and will refuse enable/approval checks.');
}
if (!chainView.relayerAddress) {
  console.warn('RELAYER_PRIVATE_KEY is not set: approvals will be issued but not posted on-chain.');
} else {
  void checkRelayerBalances();
}

let stopping = false;
(async () => {
  while (!stopping) {
    await worker.pollAll().catch((e) => console.error('poll failed:', sanitizeError(e, 500)));
    await checkRelayerBalances().catch((e) => console.error('relayer balance check failed:', sanitizeError(e, 500)));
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
