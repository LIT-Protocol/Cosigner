import { readFileSync } from 'node:fs';
if (!process.env.FORK_QUEUE) throw Error('Use npm run test:browser');
process.env.PORT = '8198';
process.env.RELAYER_PRIVATE_KEY = process.env.BROWSER_TEST_KEY;
process.env.ADMIN_TOKEN = 'local-fork-only';
process.env.ALCHEMY_API_KEY = 'forktestkey';
process.env.INFURA_API_KEY = 'forktestkey';
delete process.env.LIT_USAGE_API_KEY;
const real = globalThis.fetch;
// Both simulated RPC providers (Alchemy + Infura) point at one local Anvil fork node. Serialize
// requests to Anvil so concurrent historical + state-override batches do not trip Anvil's fork lock.
let anvilQueue = Promise.resolve();
const anvilFetch = (init) => {
  const next = anvilQueue.then(() => real('http://127.0.0.1:8567', init));
  anvilQueue = next.then(
    () => {},
    () => {},
  );
  return next;
};
globalThis.fetch = (u, i) => {
  if (String(u).startsWith('https://api.safe.global/')) {
    const all = JSON.parse(readFileSync(process.env.FORK_QUEUE, 'utf8'));
    return Response.json({
      results: String(u).includes('multisig-transactions')
        ? all.filter((t) => !!t.transactionHash === String(u).includes('executed=true'))
        : [],
    });
  }
  if (String(u).includes('forktestkey')) return anvilFetch(i);
  throw Error('unexpected call');
};
await import('../../src/server/index.ts');
