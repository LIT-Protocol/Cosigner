// Explicit opt-in only. Runs against the hosted Safe UI, real Transaction Service and Base.
import { parseEventLogs } from 'viem';
import assert from 'node:assert/strict';
import { mkdirSync } from 'node:fs';
import { setTimeout as sleep } from 'node:timers/promises';
import { chromium } from 'playwright';
import { abi, owner, rpc, createSafe, enroll, service, fork } from './base.mjs';
import { install } from './install.mjs';
import { payment, inject } from './wallet.mjs';
import { guardAbi } from '../../src/server/onchain.ts';
import { chain } from '../../src/chains.ts';

assert(!fork);
const browser = await chromium.launch();
const ctx = await browser.newContext({ viewport: { width: 1500, height: 1000 } });
const p = await ctx.newPage(),
  d = await ctx.newPage();
const button = (page, name) => page.getByRole('button', { name, exact: true });
const text = (page, name) => page.getByText(name, { exact: true });
const check = async () => {
  await button(d, 'Check now').first().click();
  await button(d, 'Check now').first().waitFor({ timeout: 90000 });
};
// Sponsored and signer-paid estimates use different controls and accessible names.
async function waitForEstimate() {
  await p.waitForFunction(() => /Gas fee\s*(?:(?:View|Edit)\s*)?<?\s*[0-9.,]+\s*ETH/.test(document.body.innerText));
}
async function review() {
  const next = button(p, 'Continue');
  await next.waitFor();
  const acknowledgement = p.getByRole('dialog').getByRole('checkbox');
  if (await acknowledgement.isVisible()) await acknowledgement.check();
  await next.click();
}
async function run() {
  const safe = await createSafe();
  const pay = payment(safe, owner.address, 1);
  const dir = 'dist/browser/' + safe;
  mkdirSync(dir, { recursive: true });
  const shot = (page, name) => page.screenshot({ path: dir + '/' + name + '.png', fullPage: true });
  await inject(ctx, pay);
  const { file } = await enroll(d, safe);
  const id = d.url().split('/safe/')[1].split('/')[0];
  const state = await d.evaluate(
    async (id) => ({
      ...(await (await fetch('/api/safes/' + id)).json()),
      runner: (await (await fetch('/api/me')).json()).runner,
    }),
    id,
  );
  await install(safe, file, state);
  await d.getByRole('link', { name: /Activity/ }).click();
  await check();
  await text(d, 'Enforcing').waitFor();
  // Indexing is asynchronous, especially for new proxies. Wait for Safe's gateway to see the installation.
  const gateway = 'https://safe-client.safe.global/v1/chains/8453/safes/' + safe;
  for (let i = 0; ; i++) {
    const info = await (await p.request.get(gateway)).json();
    if (info.nonce === 1 && info.guard?.value?.toLowerCase() === chain(8453).guard) break;
    assert(i < 60, 'Safe gateway has not indexed guard installation');
    await sleep(5000);
  }
  await p.goto('https://app.safe.global/home?safe=base:' + safe, { waitUntil: 'domcontentloaded' });
  await text(p, 'Save settings').click();
  await text(p, 'Connect Wallet').click();
  if (!(await text(p, 'Test Wallet').isVisible())) {
    try {
      await text(p, 'Test Wallet').waitFor({ timeout: 4000 });
    } catch {
      await text(p, 'Connect Wallet').click();
    }
  }
  await text(p, 'Test Wallet').click();
  await text(p, 'New transaction').click();
  await text(p, 'Send tokens').click();
  await p.getByRole('combobox', { name: /Recipient/ }).fill(owner.address);
  await p.getByPlaceholder('0', { exact: true }).fill('0.0000005');
  await button(p, 'Next').click();
  await review();
  await button(p, 'Sign').click();
  await p.getByText(/This transaction is fully signed/).waitFor();
  await button(p, 'Execute later').waitFor();
  // The background poll can win this race. Require the warning whenever the guard is still blocking.
  const approved = () =>
    rpc.readContract({ address: chain(8453).guard, abi: guardAbi, functionName: 'approvedUntil', args: [safe, pay.hash] });
  if (!(await approved())) {
    try {
      await p
        .getByText(/Cannot estimate|GS013/)
        .first()
        .waitFor({ timeout: 20000 });
    } catch (e) {
      if (!(await approved())) throw e;
    }
  }
  await shot(p, 'signed');
  await button(p, 'Execute later').click();
  const link = d.locator('a[href*="' + pay.hash + '"]');
  for (let i = 0; i < 12; i++) {
    await check();
    if ((await link.isVisible()) && (await text(d, 'Co-signed').isVisible())) break;
    await sleep(11000);
  }
  await text(d, 'Co-signed').waitFor({ timeout: 3000 });
  assert((await approved()) > BigInt(Math.floor(Date.now() / 1000)));
  await shot(d, 'approved');
  console.log('Approval', await d.getByRole('link', { name: 'Approval', exact: true }).getAttribute('href'));
  const url = new URL(await link.getAttribute('href'));
  assert.equal(url.origin, 'https://app.safe.global');
  await p.goto(url.href, { waitUntil: 'domcontentloaded' });
  await button(p, 'Execute').first().click();
  await review();
  await p.getByText(/This transaction is fully signed/).waitFor();
  await waitForEstimate();
  // Keep Safe's default fee payer. Sponsorship eligibility may change as the dialog loads.
  assert.equal(await p.getByText(/Cannot estimate|GS013/).count(), 0);
  await shot(p, 'estimate');
  pay.allowExecution();
  await button(p, 'Execute').last().click();
  await button(p, 'Finish').click({ timeout: 90000 });
  await text(p, 'Success').first().waitFor({ timeout: 90000 });
  await shot(p, 'success');

  assert.equal(await rpc.readContract({ address: safe, abi, functionName: 'nonce' }), 2n);
  assert.equal(await rpc.getBalance({ address: safe }), 0n);
  // Safe sometimes sponsors the execution. Verify the Safe event even if our wallet did not submit the outer tx.
  const execution = d.getByRole('link', { name: 'Execution', exact: true });
  for (let i = 0; i < 8; i++) {
    await check();
    if (await execution.isVisible()) break;
    await sleep(11000);
  }
  const href = await execution.getAttribute('href', { timeout: 3000 });
  const hash = new URL(href).pathname.split('/').pop();
  if (pay.executionHash) assert.equal(hash, pay.executionHash);
  const receipt = await rpc.getTransactionReceipt({ hash });
  assert.equal(receipt.status, 'success');
  const events = parseEventLogs({ abi, eventName: 'ExecutionSuccess', logs: receipt.logs });
  assert(events.some((event) => event.address.toLowerCase() === safe.toLowerCase() && event.args.txHash === pay.hash));
  await shot(d, 'executed');
  console.log('PASS', service, safe, hash);
}
try {
  await run();
} catch (e) {
  console.log('Safe step', (await p.locator('body').innerText()).slice(-650));
  await p.screenshot({ path: 'dist/safe-failure.png' });
  await d.screenshot({ path: 'dist/dashboard-failure.png' });
  console.error(
    e.shortMessage || e.message.slice(0, 600),
    e.stack
      ?.split('\n')
      .filter((x) => x.includes('live.mjs'))
      .slice(-2),
  );
  process.exitCode = 1;
} finally {
  await browser.close();
}
