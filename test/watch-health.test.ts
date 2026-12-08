import assert from 'node:assert/strict';
import { test } from 'node:test';
import type { ActionResult } from '../src/action/main.js';
import { runnerFromEnv, type Runner } from '../src/action/runner.js';
import { txFromJson } from '../src/policy/canonical.js';
import { safeTxHash } from '../src/safe/hash.js';
import { configuredSafes, safeRef, WatchHealth } from '../src/server/watch-health.js';

const address = '0x000000000000000000000000000000000000dead';
const ref = safeRef(8453, address);

test('enforcement invitations match an exact chain and Safe and default to empty', () => {
  const safes = configuredSafes('  ' + ref.toUpperCase() + ', ');
  assert.ok(safes.has(ref));
  assert.ok(!safes.has(safeRef(1, address)));
  assert.equal(configuredSafes().size, 0);
  assert.throws(() => configuredSafes(address));
});

test('production requires the enclave runner', () => {
  assert.throws(() => runnerFromEnv({ NODE_ENV: 'production' }), /LIT_USAGE_API_KEY/);
});

test('only a successful guardless Lit verdict for the designated Safe advances freshness', async () => {
  const health = new WatchHealth(ref, 300);
  let calls = 0;
  const runner: Runner = { kind: 'chipotle', async run(target, params) {
    calls++;
    assert.equal(target.guard, null);
    return { safeTxHash: safeTxHash(target.chainId, target.safe, txFromJson(params.tx)),
      verdict: { decision: 'sign', reasons: [] }, approval: null } as unknown as ActionResult;
  } };
  await health.afterPoll(1, address, 3, runner, {});
  await health.afterPoll(8453, address, 3, { ...runner, kind: 'local' }, {});
  assert.equal(health.status().ok, false);
  await health.afterPoll(8453, address, 3, runner, {});
  await health.afterPoll(8453, address, 3, runner, {});
  assert.equal(calls, 1);
  assert.ok(health.status().ok);
  assert.equal(health.status(Date.now() + 1_800_000).ok, false);
  const broken = new WatchHealth(ref, 300);
  await assert.rejects(broken.afterPoll(8453, address, 3, { ...runner, async run() { throw new Error('unavailable'); } }, {}));
  assert.equal(broken.status().ok, false);
});
