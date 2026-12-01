// Evaluate a Safe's queued transactions against the default policy, from the command line.
//   npm run check -- <chainId> <safe address> [--executed N]
// With --executed N it replays the Safe's last N executed transactions instead (as if each were
// proposed now), which is a quick way to see how the rules read real activity.
import { localRunner, runnerFromEnv } from '../src/action/runner.js';
import { txToJson, txFromJson } from '../src/policy/canonical.js';
import { defaultPolicy } from '../src/policy/defaults.js';
import type { Address } from '../src/policy/types.js';
import { safeTxHash } from '../src/safe/hash.js';
import { SafeService } from '../src/safe/sts.js';

const [chainArg, safeArg, ...rest] = process.argv.slice(2);
if (!chainArg || !safeArg) throw new Error('usage: npm run check -- <chainId> <safe> [--executed N]');
const chainId = Number(chainArg);
const safe = safeArg as Address;
const executedN = rest[0] === '--executed' ? Number(rest[1] ?? 5) : 0;
const probe = rest[0] === '--probe';

const sts = new SafeService(process.env.SAFE_API_KEY);
const info = await sts.info(chainId, safe);
if (!info) throw new Error('Safe not found on this chain');
console.log(`Safe ${safe}  ${info.threshold} of ${info.owners.length}  nonce ${info.nonce}  version ${info.version}`);
console.log(`guard ${info.guard}  modules ${info.modules.length}`);

const runner = process.env.LOCAL === '1' ? localRunner() : runnerFromEnv();
console.log(`runner: ${runner.kind}`);
const policy = defaultPolicy(chainId, safe);
const history = (await sts.executedSince(chainId, safe, new Date(Date.now() - 26 * 3600e3)))
  .filter((p) => p.transactionHash)
  .map((p) => ({ tx: p.tx, executionTxHash: p.transactionHash! }));

let queue = executedN
  ? (await sts.executedSince(chainId, safe, new Date(0), executedN)).map((p) => ({
      ...p,
      tx: { ...p.tx, nonce: String(info.nonce) },
    }))
  : await sts.pending(chainId, safe, info.nonce);
if (probe) {
  // A made-up transaction (1 wei to a burn address) that exercises every check on any Safe.
  const zero = '0x0000000000000000000000000000000000000000' as Address;
  const tx = { to: '0x000000000000000000000000000000000000dEaD' as Address, value: '1', data: '0x' as const, operation: 0 as const, safeTxGas: '0', baseGas: '0', gasPrice: '0', gasToken: zero, refundReceiver: zero, nonce: String(info.nonce) };
  queue = [{ ...(queue[0] as any), tx, safeTxHash: safeTxHash(chainId, safe, txFromJson(tx)) }];
}
if (!executedN) queue = queue.filter((p) => safeTxHash(chainId, safe, txFromJson(p.tx)) === p.safeTxHash);
console.log(`${queue.length} transaction(s) to check, ${history.length} executed in the last day\n`);

for (const p of queue) {
  const t0 = Date.now();
  try {
    const r = await runner.run(
      { chainId, safe, guard: null },
      {
        tx: txToJson(txFromJson(p.tx)),
        policy,
        history,
        rpc: { alchemy: process.env.ALCHEMY_API_KEY, infura: process.env.INFURA_API_KEY },
      },
    );
    console.log(
      `nonce ${p.tx.nonce}  ${r.verdict.decision.toUpperCase()}  ${r.safeTxHash.slice(0, 12)}…  out $${Math.round(r.verdict.outflowUsd)}  block ${r.blockNumber}  ${Date.now() - t0}ms`,
    );
    for (const reason of r.verdict.reasons) console.log(`   [${reason.level}] ${reason.rule}: ${reason.message}`);
    console.log(`   effects: ${JSON.stringify(r.effects).slice(0, 400)}`);
  } catch (e) {
    console.log(`nonce ${p.tx.nonce}  ERROR  ${(e as Error).message}  ${Date.now() - t0}ms`);
  }
  console.log();
}
console.log(`Safe service requests: ${sts.requests}`);
