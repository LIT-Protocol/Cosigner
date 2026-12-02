// Confirms the enclave's co-signer key behaves as designed:
//   npm run enclave-check -- <chainId> <safe>
// the address is the same on every call, differs per Safe, and signs the verdicts it returns.
import { recoverTypedDataAddress } from 'viem';
import { chipotleRunner } from '../src/action/runner.js';
import { defaultPolicy } from '../src/policy/defaults.js';
import type { Address } from '../src/policy/types.js';
import { receiptDomain, VERDICT_TYPES } from '../src/safe/hash.js';

const [chainArg, safeArg] = process.argv.slice(2);
const chainId = Number(chainArg);
const safe = safeArg!.toLowerCase() as Address;
const runner = chipotleRunner({
  baseUrl: process.env.LIT_API_BASE_URL ?? 'https://api2.chipotle.litprotocol.com',
  usageKey: process.env.LIT_USAGE_API_KEY!,
});
const zero = '0x0000000000000000000000000000000000000000' as Address;
const address = async (s: Address) => (await runner.run({ chainId, safe: s, guard: null }, { op: 'address' } as any)).cosigner;

const [a1, a2, other] = await Promise.all([address(safe), address(safe), address('0x00000000000000000000000000000000000000aa')]);
console.log(`co-signer for this Safe: ${a1}`);
console.log(`same on a second call:   ${a1 === a2}`);
console.log(`different for another Safe: ${a1 !== other}`);

const r = await runner.run(
  { chainId, safe, guard: null },
  {
    tx: { to: '0x000000000000000000000000000000000000dead', value: '1', data: '0x', operation: 0, safeTxGas: '0', baseGas: '0', gasPrice: '0', gasToken: zero, refundReceiver: zero, nonce: '0' },
    policy: defaultPolicy(chainId, safe),
    rpc: { alchemy: process.env.ALCHEMY_API_KEY, infura: process.env.INFURA_API_KEY },
  },
);
const signer = await recoverTypedDataAddress({
  domain: receiptDomain(chainId, safe),
  types: VERDICT_TYPES,
  primaryType: 'Verdict',
  message: { safeTxHash: r.safeTxHash, decision: r.verdict.decision, policyHash: r.policyHash, blockNumber: BigInt(r.blockNumber), enforcing: r.enforcing },
  signature: r.verdictSignature,
});
console.log(`verdict "${r.verdict.decision}" at block ${r.blockNumber}, signed by the co-signer: ${signer.toLowerCase() === a1}`);
console.log(`approval issued without a guard: ${r.approval !== null}`);
if (a1 !== a2 || a1 === other || signer.toLowerCase() !== a1 || r.approval) process.exit(1);
