import assert from 'node:assert/strict';
import { test } from 'node:test';
import { findings, largestWindow, type ScanReport } from '../src/server/scan.js';

const MODULE = '0x4c10000000000000000000000000000000000090' as const;
const GUARD = '0x6a4d000000000000000000000000000000000001' as const;
const SPENDER = '0x1111111254eeb25477b68fb85ed929f73a960582' as const;

const setup = (over: Partial<ScanReport['setup']> = {}): ScanReport['setup'] => ({
  owners: 4,
  threshold: 2,
  version: '1.4.1',
  modules: [],
  guard: null,
  cosigner: false,
  fallbackHandler: null,
  nonce: 62,
  ...over,
});
const history = (over: Partial<NonNullable<ScanReport['history']>> = {}): NonNullable<ScanReport['history']> => ({
  scanned: 62,
  truncated: false,
  from: '2025-01-01T00:00:00Z',
  to: '2026-11-01T00:00:00Z',
  delegatecalls: 0,
  delegatecallTargets: [],
  authorityChanges: 0,
  control: { owners: 0, threshold: 0, modules: 0, guard: 0, other: 0 },
  unlimitedApprovals: 0,
  unlimitedSpenders: [],
  recipients: 0,
  largestOutflowUsd: 0,
  largestDayUsd: 0,
  ...over,
});
const titles = (f: ReturnType<typeof findings>) => f.map((x) => x.title);
const text = (f: ReturnType<typeof findings>) => f.map((x) => `${x.title} ${x.detail}`).join('\n');

test('a history with nothing notable adds no findings', () => {
  const f = findings(setup(), 5000, history());
  assert.deepEqual(titles(f), ['Nothing checks a transaction once 2 owners have signed it', '2 of 4 is not a majority of the owners']);
  // The same as when the history could not be read, or the Safe has made no transactions.
  assert.deepEqual(titles(findings(setup(), 5000, null)), titles(f));
  assert.deepEqual(titles(findings(setup(), 5000, history({ scanned: 0 }))), titles(f));
});

test('payments are mentioned only when some were priced', () => {
  // Paid addresses in tokens the report cannot price.
  assert.ok(!/paid/.test(text(findings(setup(), 5000, history({ recipients: 0, largestOutflowUsd: 0 })))));
  const f = findings(setup(), 5000, history({ recipients: 3, largestOutflowUsd: 1200, largestDayUsd: 2500 }));
  const note = f.find((x) => x.title === 'Most paid out in any 24 hours: $2,500')!;
  assert.match(note.detail, /paid 3 addresses, and its largest single payment was \$1,200\./);
  assert.match(note.detail, /A daily limit above \$2,500/);
  // A limit that fits the history would be no limit on what the Safe holds.
  assert.ok(!/24 hours/.test(text(findings(setup(), 2000, history({ recipients: 3, largestOutflowUsd: 1200, largestDayUsd: 2500 })))));
  assert.ok(/24 hours/.test(text(findings(setup(), 0, history({ recipients: 3, largestOutflowUsd: 1200, largestDayUsd: 2500 })))));
  // One payment: the two figures are the same, so only one is given.
  const one = findings(setup(), 5000, history({ scanned: 1, recipients: 1, largestOutflowUsd: 40, largestDayUsd: 40 })).at(-1)!;
  assert.match(one.detail, /^In its one transaction, the Safe paid 1 address\. /);
});

test('one owner, one key', () => {
  const f = findings(setup({ owners: 1, threshold: 1 }), 0, null);
  assert.deepEqual(titles(f), ['One key controls this Safe']);
  assert.match(f[0]!.detail, /^Its only owner can move everything it holds/);
  assert.match(findings(setup({ owners: 3, threshold: 1 }), 0, null)[0]!.detail, /^Any one of the 3 owners/);
});

test('every owner must sign', () => {
  const f = findings(setup({ owners: 2, threshold: 2 }), 0, null);
  assert.deepEqual(titles(f), ['Nothing checks a transaction once 2 owners have signed it', 'One lost key locks this Safe']);
  assert.match(f[0]!.detail, /whatever both owners sign/);
  assert.match(findings(setup({ owners: 3, threshold: 3 }), 0, null)[1]!.detail, /needs all 3 owners/);
});

test('another guard does not hide a single-key Safe', () => {
  const f = findings(setup({ owners: 2, threshold: 1, guard: GUARD }), 0, null);
  assert.deepEqual(titles(f), ['One key controls this Safe', 'A transaction guard is installed']);
  assert.match(f[0]!.detail, /The guard is the only other check\.$/);
  // With a threshold above one, the guard is all the report can say.
  assert.deepEqual(titles(findings(setup({ owners: 3, threshold: 2, guard: GUARD }), 0, null)), ['A transaction guard is installed']);
});

test('behind Lit Cosigner', () => {
  const f = findings(setup({ guard: GUARD, cosigner: true }), 0, history({ authorityChanges: 1, control: { owners: 0, threshold: 0, modules: 0, guard: 1, other: 0 } }));
  assert.deepEqual(titles(f), ['Lit Cosigner’s guard is installed']);
  // A module is still the most serious thing on the page.
  const m = findings(setup({ guard: GUARD, cosigner: true, modules: [MODULE] }), 0, history());
  assert.deepEqual(m.map((x) => x.level), ['high', 'good']);
});

test('modules', () => {
  const one = findings(setup({ modules: [MODULE] }), 0, null).find((x) => /module/.test(x.title))!;
  assert.equal(one.title, '1 module can move funds without owner signatures');
  assert.match(one.detail, /On Safe 1\.4\.1, module transactions also skip any guard\. Check that it is still needed/);
  // No claim about the guard when the version is unknown, or from 1.5 on.
  for (const version of [null, '1.5.0']) {
    assert.ok(!/skip any guard/.test(text(findings(setup({ modules: [MODULE], version }), 0, null))));
  }
  const many = findings(setup({ modules: Array.from({ length: 8 }, () => MODULE) }), 0, null).find((x) => /module/.test(x.title))!;
  assert.match(many.detail, /and 3 more\.$/);
});

test('old versions', () => {
  assert.ok(titles(findings(setup({ version: '1.1.1' }), 0, null)).includes('Safe version 1.1.1 cannot use a guard'));
  assert.ok(!text(findings(setup({ version: '1.3.0+L2' }), 0, null)).includes('cannot use a guard'));
  assert.ok(!text(findings(setup({ version: null }), 0, null)).includes('cannot use a guard'));
});

test('history findings', () => {
  const f = findings(
    setup(),
    0,
    history({
      truncated: true,
      scanned: 100,
      delegatecalls: 3,
      delegatecallTargets: [MODULE, GUARD],
      authorityChanges: 4,
      control: { owners: 2, threshold: 1, modules: 0, guard: 0, other: 1 },
      unlimitedApprovals: 2,
      unlimitedSpenders: [SPENDER],
    }),
  );
  const all = text(f);
  assert.match(all, /3 DELEGATECALLs to outside code In its last 100 transactions, the Safe ran code from 2 contracts .* 3 times in all\./);
  assert.match(all, /2 unlimited token approvals still in force Approvals given in its last 100 transactions still let one contract spend/);
  assert.match(all, /4 changes to who controls the Safe In its last 100 transactions: 2 owner changes, 1 threshold change and 1 other settings change\. Each took effect/);
  const single = text(findings(setup(), 0, history({ authorityChanges: 1, control: { owners: 0, threshold: 0, modules: 1, guard: 0, other: 0 } })));
  assert.match(single, /1 change to who controls the Safe In its 62 transactions: 1 module change\. It took effect/);
  // Most serious first.
  assert.deepEqual(f.map((x) => x.level), ['high', 'medium', 'medium', 'medium', 'info']);
});

test('the largest 24 hours of payments', () => {
  const h = 3600 * 1000;
  assert.equal(largestWindow([]), 0);
  assert.equal(largestWindow([{ at: 0, usd: 5 }]), 5);
  // Two payments 23 hours apart count together; a third, 25 hours after the first, joins only the second.
  assert.equal(largestWindow([{ at: 0, usd: 100 }, { at: 23 * h, usd: 50 }, { at: 25 * h, usd: 20 }]), 150);
  assert.equal(largestWindow([{ at: 25 * h, usd: 200 }, { at: 0, usd: 100 }, { at: 23 * h, usd: 50 }]), 250);
  assert.equal(largestWindow([{ at: 0, usd: 100 }, { at: 24 * h, usd: 100 }]), 100);
});
