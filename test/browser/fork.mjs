import { chromium } from 'playwright';
import { owner, service, createSafe, enroll, rpc, wallet, sent, abi } from './base.mjs';
import { zeroAddress, encodePacked, concat, encodeFunctionData, parseAbi } from 'viem';
import { safeTxHash } from '../../src/safe/hash.ts';
import { txToJson } from '../../src/policy/canonical.ts';
import { readFileSync, writeFileSync } from 'node:fs';
import assert from 'node:assert/strict';
assert(process.env.FORK_QUEUE && process.env.LOCAL_FORK === '1');
await rpc.request({ method: 'anvil_setBalance', params: [owner.address, '0x100000000000000'] });
const safe = await createSafe();
const b = await chromium.launch(),
  d = await b.newPage();
await d.exposeFunction('sign', (message) => owner.signMessage({ message }));
await d.addInitScript((address) => {
  window.ethereum = {
    request: async ({ method, params }) =>
      method === 'eth_chainId' ? '0x2105' : method === 'eth_requestAccounts' ? [address] : window.sign(params[0]),
  };
}, owner.address);
try {
  const { file } = await enroll(d, safe);
  console.log('enrolled', d.url());
  const all = [];
  const mk = (to, value, nonce, data = '0x', operation = 0) => ({
    to,
    value,
    data,
    operation,
    safeTxGas: 0n,
    baseGas: 0n,
    gasPrice: 0n,
    gasToken: zeroAddress,
    refundReceiver: zeroAddress,
    nonce,
  });
  const add = async (tx) => {
    const safeTxHash_ = safeTxHash(8453, safe, tx),
      signature = await owner.sign({ hash: safeTxHash_ });
    const row = {
      ...txToJson(tx),
      safeTxHash: safeTxHash_,
      submissionDate: new Date().toISOString(),
      confirmations: [{ owner: owner.address, signature }],
    };
    const call = {
      address: safe,
      abi,
      functionName: 'execTransaction',
      args: [
        tx.to,
        tx.value,
        tx.data,
        tx.operation,
        tx.safeTxGas,
        tx.baseGas,
        tx.gasPrice,
        tx.gasToken,
        tx.refundReceiver,
        signature,
      ],
    };
    all.push(row);
    const save = () => writeFileSync(process.env.FORK_QUEUE, JSON.stringify(all));
    save();
    return {
      simulate: () => rpc.simulateContract({ ...call, account: owner }),
      run: async () => {
        row.transactionHash = (await sent(await wallet.writeContract(call))).transactionHash;
        save();
        await rpc.request({ method: 'anvil_mine', params: ['0x3'] });
      },
    };
  };
  const data = encodeFunctionData({
    abi: parseAbi(['function multiSend(bytes)']),
    functionName: 'multiSend',
    args: [
      concat(
        file.transactions.map((t) =>
          encodePacked(
            ['uint8', 'address', 'uint256', 'uint256', 'bytes'],
            [0, t.to, 0n, BigInt((t.data.length - 2) / 2), t.data],
          ),
        ),
      ),
    ],
  });
  await (await add(mk('0x9641d764fc13c8B624c04430C7356C1C7C8102e2', 0n, 0n, data, 1))).run();
  const pay = await add(mk(owner.address, 500000000000n, 1n));
  await assert.rejects(pay.simulate(), /revert/);
  console.log('blocked before approval');
  await d.getByRole('link', { name: /Activity/ }).click();
  const check = async () => {
    await d.getByText('Check now', { exact: true }).first().click();
    await d.getByText('Check now', { exact: true }).first().waitFor({ timeout: 60000 });
    console.log((await d.locator('body').innerText()).slice(0, 990));
  };
  await check();
  await d.getByText(/Send 0\.0000005 ETH to Test owner/).waitFor({ timeout: 4000 });
  await d.getByText('Co-signed', { exact: true }).waitFor({ timeout: 4000 });
  // Replay only the dashboard response to cover short-lived or exceptional relay states.
  // The real approval and execution below still go through the deployed guard on Anvil.
  const endpoint = /\/api\/safes\/\d+$/;
  for (const label of ['Posting approval', 'Approval failed', 'Approval expired']) {
    await d.route(endpoint, async (route) => {
      const response = await route.fetch();
      const json = await response.json();
      const queued = json.transactions.find((t) => t.status === 'queued');
      if (label === 'Approval expired') queued.result.approval.validUntil = 1;
      else queued.approval_tx = null;
      if (label === 'Approval failed') queued.approval_error = 'test failure';
      await route.fulfill({ response, json });
    });
    await d.reload();
    await d.getByText(label, { exact: true }).waitFor();
    assert.equal(await d.getByText('Co-signed', { exact: true }).count(), 0);
    assert.equal(await d.getByText(/Approved until/).count(), 0);
    await d.unroute(endpoint);
  }
  await d.reload();
  await d.getByText('Co-signed', { exact: true }).waitFor();
  assert.equal((await pay.simulate()).result, true);
  await pay.run();
  const hold = await add(mk('0x0000000000000000000000000000000000001234', 500000000000n, 2n));
  await new Promise((r) => setTimeout(r, 10500));
  await check();
  await d.getByText('Held', { exact: true }).waitFor({ timeout: 4000 });
  await assert.rejects(hold.simulate(), /revert/);
  await d.getByText('Executed', { exact: true }).waitFor();
  await d.getByText(/Choose “Execute later”/).waitFor();
  assert.equal(await rpc.getBalance({ address: safe }), 500000000000n);
  // Start the exit at the held payment's nonce, with no approval or worker poll.
  await d.getByRole('link', { name: 'Enforcement', exact: true }).click();
  const button = (name) => d.getByRole('button', { name, exact: true });
  await button('Uninstall the guard').click();
  await d.getByText(/Starting the exit needs no co-signer approval/).waitFor();
  await d.getByText(/Give the estimate a moment/).waitFor();
  await d.getByText(/Don’t override the gas limit/).waitFor();
  const download = d.waitForEvent('download');
  await button('Download the file').click();
  const batch = JSON.parse(readFileSync(await (await download).path(), 'utf8'));
  assert.equal(batch.transactions.length, 1);
  const [exit] = batch.transactions;
  assert.equal(exit.data, '0x23dc6d9a');
  assert.equal(exit.value, '0');
  const start = await add(mk(exit.to, 0n, 2n, exit.data));
  assert.equal((await start.simulate()).result, true);
  const liveRead = () => d.waitForResponse((r) => r.url().endsWith('?live=1') && r.request().method() === 'GET');
  const manual = liveRead();
  await button('Check now').last().click();
  assert.equal((await manual).status(), 200);
  await d.getByText(/Guard checked at/).waitFor();
  await start.run();
  // The server's five-minute worker still has the pre-exit snapshot. Leave the guide
  // untouched and require its own 20-second refresh to discover the exit on-chain.
  await d.getByText('Your owners started an exit').waitFor({ timeout: 26000 });
  const countdown = d.getByText(/s remaining$/);
  const before = await countdown.innerText();
  await d.waitForTimeout(1200);
  assert.notEqual(await countdown.innerText(), before);
  const focus = liveRead();
  await d.evaluate(() => window.dispatchEvent(new Event('focus')));
  assert.equal((await focus).status(), 200);
  assert.equal(await button('Download again').count(), 0);
  await button('Cancel the exit').click();
  await d.getByText(/This change also needs co-signer approval/).waitFor();
  console.log('Exit executed without approval and guide refreshed from chain');
  await import('./legacy.mjs');
  console.log('PASS');
} catch (e) {
  console.log((await d.locator('body').innerText()).slice(-800));
  console.log(e.message.slice(0, 1500));
  process.exitCode = 1;
} finally {
  await b.close();
}
