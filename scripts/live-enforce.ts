// A full enforcement run against a real chain, the real Safe Transaction Service, the enclave and
// a running Cosigner service. Creates a small test Safe owned by DEPLOYER_PRIVATE_KEY.
//   npm run live-enforce -- <chainId> [existing test safe]
// Needs the service running locally (npm run dev) with RELAYER_PRIVATE_KEY set.
import { createPublicClient, createWalletClient, encodeFunctionData, getAddress, http, parseAbi, parseEther, parseEventLogs, zeroAddress, type Hex } from 'viem';
import { privateKeyToAccount } from 'viem/accounts';
import { createSiweMessage } from 'viem/siwe';
import { chain } from '../src/chains.js';
import type { Address, SafeTx } from '../src/policy/types.js';
import { safeTxHash } from '../src/safe/hash.js';

const chainId = Number(process.argv[2]);
const c = chain(chainId);
const SERVICE = process.env.SERVICE_URL ?? `http://localhost:${process.env.PORT ?? 8080}`;
const FACTORY = '0x4e1DCf7AD4e460CfD30791CCC4F9c8a4f820ec67';
const SINGLETON_L2 = '0x29fcB43b46531BcA003ddC8FCB67FFE91900C762';
const FALLBACK = '0xfd0732Dc9E303f09fCEf3a7388Ad10A83459Ec99';

const owner = privateKeyToAccount(process.env.DEPLOYER_PRIVATE_KEY as Hex);
const transport = http(`https://${c.alchemyHost}/v2/${process.env.ALCHEMY_API_KEY}`);
const pub = createPublicClient({ transport });
const wallet = createWalletClient({ account: owner, transport, chain: { id: chainId, name: c.name, nativeCurrency: { name: 'Ether', symbol: 'ETH', decimals: 18 }, rpcUrls: { default: { http: [] } } } });
const safeAbi = parseAbi([
  'function setup(address[] owners, uint256 threshold, address to, bytes data, address fallbackHandler, address paymentToken, uint256 payment, address paymentReceiver)',
  'function execTransaction(address to, uint256 value, bytes data, uint8 operation, uint256 safeTxGas, uint256 baseGas, uint256 gasPrice, address gasToken, address refundReceiver, bytes signatures) payable returns (bool)',
  'function nonce() view returns (uint256)',
]);
const factoryAbi = parseAbi([
  'function createProxyWithNonce(address singleton, bytes initializer, uint256 saltNonce) returns (address proxy)',
  'event ProxyCreation(address indexed proxy, address singleton)',
]);
const sleep = (ms: number) => new Promise((r) => setTimeout(r, ms));
const step = (s: string) => console.log(`\n== ${s}`);
const sent = async (hash: Hex) => {
  const r = await pub.waitForTransactionReceipt({ hash });
  if (r.status !== 'success') throw new Error(`transaction ${hash} reverted`);
  return r;
};

// ---- a session with the service, as the Safe's owner
let cookie = '';
async function api(path: string, init: { method?: string; body?: unknown } = {}) {
  const res = await fetch(SERVICE + path, {
    method: init.method ?? 'GET',
    headers: { ...(init.body !== undefined ? { 'content-type': 'application/json' } : {}), cookie, origin: new URL(SERVICE).origin },
    body: init.body !== undefined ? JSON.stringify(init.body) : undefined,
  });
  const set = res.headers.get('set-cookie');
  if (set) cookie = set.split(';')[0]!;
  const json: any = await res.json();
  if (!res.ok) throw new Error(`${path}: ${json.error}`);
  return json;
}

step('sign in to the service with the owner wallet');
const { nonce } = await api('/api/auth/nonce');
const message = createSiweMessage({ address: owner.address, chainId, domain: new URL(SERVICE).host, nonce, uri: new URL(SERVICE).origin, version: '1', issuedAt: new Date() });
await api('/api/auth/login', { method: 'POST', body: { message, signature: await owner.signMessage({ message }) } });
console.log(`signed in as ${owner.address}`);

// ---- the test Safe
let safe = process.argv[3]?.toLowerCase() as Address | undefined;
if (!safe) {
  step('create a 1-of-1 test Safe');
  const initializer = encodeFunctionData({ abi: safeAbi, functionName: 'setup', args: [[owner.address], 1n, zeroAddress, '0x', FALLBACK, zeroAddress, 0n, zeroAddress] });
  const r = await sent(await wallet.writeContract({ address: FACTORY, abi: factoryAbi, functionName: 'createProxyWithNonce', args: [SINGLETON_L2, initializer, BigInt(Date.now())] }));
  safe = parseEventLogs({ abi: factoryAbi, logs: r.logs })[0]!.args.proxy.toLowerCase() as Address;
  await sent(await wallet.sendTransaction({ to: safe, value: parseEther('0.0006') }));
  console.log(`Safe ${safe}, funded with 0.0006 ETH`);
}

const onchainNonce = () => pub.readContract({ address: safe!, abi: safeAbi, functionName: 'nonce' });
const mk = (over: Partial<SafeTx>, n: bigint): SafeTx => ({ to: zeroAddress, value: 0n, data: '0x', operation: 0, safeTxGas: 0n, baseGas: 0n, gasPrice: 0n, gasToken: zeroAddress, refundReceiver: zeroAddress, nonce: n, ...over });
const sign = (tx: SafeTx) => owner.sign({ hash: safeTxHash(chainId, safe!, tx) });
const execArgs = (tx: SafeTx, sig: Hex) => [tx.to, tx.value, tx.data, tx.operation, tx.safeTxGas, tx.baseGas, tx.gasPrice, tx.gasToken, tx.refundReceiver, sig] as const;
async function execute(tx: SafeTx) {
  return sent(await wallet.writeContract({ address: safe!, abi: safeAbi, functionName: 'execTransaction', args: execArgs(tx, await sign(tx)) }));
}
async function wouldExecute(tx: SafeTx): Promise<boolean> {
  return pub.simulateContract({ account: owner, address: safe!, abi: safeAbi, functionName: 'execTransaction', args: execArgs(tx, await sign(tx)) }).then(() => true, () => false);
}
/** Proposes a transaction to the Safe Transaction Service, as an owner would from Safe{Wallet}. */
async function propose(tx: SafeTx) {
  const hash = safeTxHash(chainId, safe!, tx);
  const body = { to: getAddress(tx.to), value: tx.value.toString(), data: tx.data === '0x' ? null : tx.data, operation: tx.operation, safeTxGas: '0', baseGas: '0', gasPrice: '0', gasToken: zeroAddress, refundReceiver: zeroAddress, nonce: Number(tx.nonce), contractTransactionHash: hash, sender: owner.address, signature: await sign(tx) };
  for (let i = 0; i < 30; i++) {
    const res = await fetch(`https://api.safe.global/tx-service/${c.safeSlug}/api/v2/safes/${getAddress(safe!)}/multisig-transactions/`, {
      method: 'POST',
      headers: { 'content-type': 'application/json', authorization: `Bearer ${process.env.SAFE_API_KEY}` },
      body: JSON.stringify(body),
    });
    if (res.ok) return hash;
    const text = await res.text();
    // A brand-new Safe takes a little while to be indexed.
    if (i === 29 || /already|exists/i.test(text)) throw new Error(`could not propose: ${res.status} ${text.slice(0, 200)}`);
    await sleep(10_000);
  }
  return hash;
}
async function verdictFor(id: number, hash: Hex, want?: (t: any) => boolean) {
  for (let i = 0; i < 40; i++) {
    await api(`/api/safes/${id}/check`, { method: 'POST', body: {} }).catch(() => {});
    const s = await api(`/api/safes/${id}`);
    const t = s.transactions.find((x: any) => x.safe_tx_hash === hash);
    if (t?.decision && (!want || want(t))) return { s, t };
    await sleep(11_000);
  }
  throw new Error('no verdict from the service');
}

step('enrol the Safe with the service');
const enrolled = await api('/api/safes', { method: 'POST', body: { chainId, address: safe, label: 'Cosigner live test' } });
console.log(`co-signer ${enrolled.cosigner}, guard ${enrolled.guard}, enforcing ${enrolled.enforcing}`);

step('set a small policy: $1 a day, the owner as a known recipient');
const policy = enrolled.pendingPolicy ?? enrolled.policy;
policy.allowlist = [{ address: owner.address.toLowerCase(), label: 'Owner', role: 'recipient' }];
policy.rules.outflowLimit = { usd: 1, windowHours: 24 };
const afterPolicy = await api(`/api/safes/${enrolled.id}/policy`, { method: 'PUT', body: policy });

if (!afterPolicy.enforcing) {
  step('turn enforcement on with the plan the dashboard hands out');
  const p = await api(`/api/safes/${enrolled.id}/plan/enable?exitDays=1`);
  for (const s of p.steps) {
    console.log(`  ${s.what}`);
    await execute(mk({ to: s.to, data: s.data }, await onchainNonce()));
  }
}

step('a payment inside the policy');
const small = mk({ to: owner.address, value: parseEther('0.0001') }, await onchainNonce());
console.log(`executable with the owner signature alone: ${await wouldExecute(small)}`);
const h1 = await propose(small).catch((e) => { if (/already|exists|422|400/.test(e.message)) return safeTxHash(chainId, safe!, small); throw e; });
const a = await verdictFor(enrolled.id, h1, (t) => t.decision === 'sign' && !!t.approval_tx);
console.log(`enforcing ${a.s.enforcing}; verdict ${a.t.decision}; approval tx ${a.t.approval_tx}`);
for (const r of a.t.result.verdict.reasons) console.log(`  [${r.level}] ${r.message}`);
console.log(`executable now: ${await wouldExecute(small)}`);
const done = await execute(small);
console.log(`executed in ${done.transactionHash}`);

step('a payment over the limit');
// Worth more than the $1 limit on its own at any ETH price above about $1,450.
const bigValue = parseEther('0.0007');
if ((await pub.getBalance({ address: safe })) < bigValue + parseEther('0.0001')) {
  await sent(await wallet.sendTransaction({ to: safe, value: parseEther('0.0005') }));
}
const big = mk({ to: owner.address, value: bigValue }, await onchainNonce());
const h2 = await propose(big);
const b = await verdictFor(enrolled.id, h2, (t) => !t.result.verdict.reasons.some((r: any) => r.rule === 'facts'));
console.log(`verdict ${b.t.decision}; approval issued: ${!!b.t.result.approval}`);
for (const r of b.t.result.verdict.reasons) console.log(`  [${r.level}] ${r.message}`);
console.log(`executable: ${await wouldExecute(big)}`);

const pass = a.s.enforcing && a.t.decision === 'sign' && b.t.decision === 'refuse' && !b.t.result.approval && !(await wouldExecute(big));
console.log(`\n${pass ? 'PASS' : 'FAIL'}  Safe ${safe}`);
process.exit(pass ? 0 : 1);
