// The fork has the deployed Safe factory, guards and price feeds. No live writes.
import { spawn, execFileSync } from 'node:child_process';
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { generatePrivateKey } from 'viem/accounts';
import { setTimeout as delay } from 'node:timers/promises';
import assert from 'node:assert/strict';

assert(process.env.ALCHEMY_API_KEY);
const db = 'cosigner_browser_' + process.pid;
const dir = mkdtempSync(join(tmpdir(), 'cosigner-'));
const queue = join(dir, 'queue.json');
writeFileSync(queue, '[]');
const env = {
  PATH: process.env.PATH,
  HOME: process.env.HOME,
  USER: process.env.USER,
  LOCAL_FORK: '1',
  SERVICE_URL: 'http://localhost:8198',
  BROWSER_TEST_KEY: generatePrivateKey(),
  FORK_QUEUE: queue,
  DATABASE_URL: 'postgresql://localhost/' + db,
};
let anvil, server;
async function ready(child, url, init) {
  for (let i = 0; i < 100; i++) {
    assert.equal(child.exitCode, null, 'test process stopped');
    if (
      await fetch(url, init).then(
        (r) => r.ok,
        () => false,
      )
    )
      return;
    await delay(150);
  }
  throw Error('Test service unavailable');
}
execFileSync('createdb', ['-h', 'localhost', db]);
try {
  anvil = spawn(
    'anvil',
    ['--fork-url', 'https://base-mainnet.g.alchemy.com/v2/' + process.env.ALCHEMY_API_KEY, '--port', '8567', '--silent'],
    { stdio: 'ignore' },
  );
  await ready(anvil, 'http://127.0.0.1:8567', {
    method: 'POST',
    headers: { 'content-type': 'application/json' },
    body: JSON.stringify({ jsonrpc: '2.0', method: 'eth_chainId', id: 1, params: [] }),
  });
  server = spawn(process.execPath, ['--import', 'tsx', 'test/browser/fork-server.mjs'], { env, stdio: 'inherit' });
  await ready(server, env.SERVICE_URL + '/app');
  execFileSync(process.execPath, ['--import', 'tsx', 'test/browser/fork.mjs'], { env, stdio: 'inherit' });
} finally {
  server?.kill();
  anvil?.kill();
  rmSync(dir, { recursive: true, force: true });
  execFileSync('dropdb', ['-h', 'localhost', '--force', db]);
}
