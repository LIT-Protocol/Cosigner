// Comprehensive anti-bricking & failure-mode tests:
// - Safe compatibility gates (pre-1.3.0, missing version, EIP-1167 / zero slot 0, custom singletons,
//   unrecognised proxy bytecode, existing guards, contract-owner threshold warnings, expired cancel-exit)
// - Live PreflightHelper verification (enable, exit, remove) & preflightCosigner readiness checks
//   against real Safe + CosignerGuard + SignatureGate + MultiSendCallOnly on Anvil
// - Offline emergency escape via scripts/emergency-exit.ts (dead co-signer, unrelated guard refusal,
//   RPC chainId mismatch, graceful fallback when state overrides are unsupported)
// - Error sanitization (redacting Alchemy / Infura API keys and RPC URLs)
// - Cancelling a stuck nonce when the daily outflow limit is 100% exhausted
// - Worker self-healing (policy_versions recovery only while enforcing + preserving newer edits as
//   pending, manual wallet relay reconciliation without server relayer, approval drift without
//   bypassing renewal threshold, raw selector retry)
// - Real PostgreSQL migration & policy_versions concurrency test (when local Postgres is available)
import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { execFileSync, spawn, spawnSync, type ChildProcess } from 'node:child_process';
import { existsSync, mkdirSync, readFileSync, rmSync, symlinkSync } from 'node:fs';
import type { AddressInfo } from 'node:net';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { after, before, test } from 'node:test';
import {
  createPublicClient,
  createTestClient,
  createWalletClient,
  encodeFunctionData,
  http,
  keccak256,
  pad,
  parseAbi,
  parseEther,
  parseEventLogs,
  zeroAddress,
  type Hex,
} from 'viem';
import { privateKeyToAccount } from 'viem/accounts';
import { mainnet } from 'viem/chains';
import { buildEmergencyExit } from '../scripts/emergency-exit.js';
import { currentRelease, localRunner } from '../src/action/runner.js';
import { CHAINS } from '../src/chains.js';
import { policyHash, txToJson } from '../src/policy/canonical.js';
import { defaultPolicy } from '../src/policy/defaults.js';
import type { Address, Policy, SafeTx } from '../src/policy/types.js';
import { safeTxHash } from '../src/safe/hash.js';
import { createCosignerServer } from '../src/server/app.js';
import { Auth } from '../src/server/auth.js';
import { connect, migrate } from '../src/server/db.js';
import { findBlockedGate, gateAddress, gateInitCode, STOCK_HANDLERS } from '../src/server/gates.js';
import {
  guardAbi,
  guardHasDisable,
  isEip7702Delegation,
  isKnownGuard,
  isLegacyGuard,
  KNOWN_GUARDS,
  LEGACY_GUARD,
  safeAbi,
  SUPPORTED_PROXY_CODEHASHES,
  SUPPORTED_SINGLETONS,
  supportedSafeVersion,
  type SafeState,
} from '../src/server/onchain.js';
import { DEFAULT_MULTISEND_CALL_ONLY, packPlanBatch, plan } from '../src/server/plans.js';
import { assessSafeCompatibility, preflightCosigner, preflightEnable, preflightExit, preflightRemove } from '../src/server/preflight.js';
import { sanitizeError } from '../src/server/sanitize.js';
import { WatchHealth } from '../src/server/watch-health.js';
import { Worker, type SafeRow } from '../src/server/worker.js';

const artifact = (p: string) => `contracts/out/${p}`;
const ready =
  spawnSync('anvil', ['--version']).status === 0 &&
  existsSync(artifact('Safe.sol/Safe.json')) &&
  existsSync(artifact('MultiSendCallOnly.sol/MultiSendCallOnly.json')) &&
  existsSync(artifact('CompatibilityFallbackHandler.sol/CompatibilityFallbackHandler.json')) &&
  existsSync('dist/action.template.js');

const pgHost = process.env.PGHOST ?? 'localhost';
const pgUser = process.env.PGUSER ?? '';
const pgCliArgs = ['-h', pgHost, ...(pgUser ? ['-U', pgUser] : [])];
const pgUrlFor = (dbName: string) => `postgresql://${pgUser ? `${pgUser}@` : ''}${pgHost}/${dbName}`;
const pgReady =
  spawnSync('pg_isready', pgCliArgs).status === 0 &&
  spawnSync('which', ['createdb']).status === 0;

const PORT = 8597;
const RPC = `http://127.0.0.1:${PORT}`;
const KEYS = [
  '0xac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80',
  '0x59c6995e998f97a5a0044966f0945389dc9e86dae88c7a8412f4603b6b78690d',
] as const;
const owners = KEYS.map((k) => privateKeyToAccount(k)).sort((a, b) =>
  a.address.toLowerCase() < b.address.toLowerCase() ? -1 : 1,
);
const deployer = privateKeyToAccount(KEYS[0]);

const PROD_GUARD = CHAINS[1]!.guard!;
const STOCK_141 = STOCK_HANDLERS[2]!;
const GATE_141 = gateAddress(PROD_GUARD, STOCK_141);
const CANON_SAFE_141 = '0x41675c099f32341bf84bfc5382af534df5c7461a' as Address;
const CANON_PROXY_141_HASH = '0xd7d408ebcd99b2b70be43e20253d6d92a8ea8fab29bd3be7f55b10032331fb4c' as Hex;
const VENDOR = '0x00000000000000000000000000000000000be1d0' as Address;

const chain = { ...mainnet, rpcUrls: { default: { http: [RPC] } } };
const pub = createPublicClient({ chain, transport: http(RPC) });
const wallet = createWalletClient({ chain, transport: http(RPC), account: deployer });
const testClient = createTestClient({ chain, transport: http(RPC), mode: 'anvil' });

const setupAbi = parseAbi([
  'function setup(address[] owners, uint256 threshold, address to, bytes data, address fallbackHandler, address paymentToken, uint256 payment, address paymentReceiver)',
  'function execTransaction(address to, uint256 value, bytes data, uint8 operation, uint256 safeTxGas, uint256 baseGas, uint256 gasPrice, address gasToken, address refundReceiver, bytes signatures) payable returns (bool)',
  'function nonce() view returns (uint256)',
]);
const factoryAbi = parseAbi([
  'function createProxyWithNonce(address singleton, bytes initializer, uint256 saltNonce) returns (address proxy)',
  'event ProxyCreation(address indexed proxy, address singleton)',
]);

let anvil: ChildProcess;
let factory: Address;

async function deployContract(path: string): Promise<Address> {
  const { bytecode } = JSON.parse(readFileSync(artifact(path), 'utf8'));
  const hash = await wallet.sendTransaction({ data: bytecode.object as Hex });
  const rc = await pub.waitForTransactionReceipt({ hash });
  return rc.contractAddress!.toLowerCase() as Address;
}

async function deploySafeProxy(fallbackHandler: Address, salt: bigint): Promise<Address> {
  const initializer = encodeFunctionData({
    abi: setupAbi,
    functionName: 'setup',
    args: [owners.map((o) => o.address), 2n, zeroAddress, '0x', fallbackHandler, zeroAddress, 0n, zeroAddress],
  });
  const hash = await wallet.writeContract({
    address: factory,
    abi: factoryAbi,
    functionName: 'createProxyWithNonce',
    args: [CANON_SAFE_141, initializer, salt],
  });
  const rc = await pub.waitForTransactionReceipt({ hash });
  const proxy = parseEventLogs({ abi: factoryAbi, logs: rc.logs })[0]!.args.proxy.toLowerCase() as Address;
  await testClient.setBalance({ address: proxy, value: parseEther('100') });
  return proxy;
}

function mkTx(over: Partial<SafeTx>, nonce: bigint): SafeTx {
  return {
    to: zeroAddress,
    value: 0n,
    data: '0x',
    operation: 0,
    safeTxGas: 0n,
    baseGas: 0n,
    gasPrice: 0n,
    gasToken: zeroAddress,
    refundReceiver: zeroAddress,
    nonce,
    ...over,
  };
}

async function execSafeTx(safe: Address, tx: SafeTx): Promise<Hex> {
  const hash = safeTxHash(1, safe, tx);
  const sigs = await Promise.all(owners.map((o) => o.sign({ hash })));
  const signatures = `0x${sigs.map((s) => s.slice(2)).join('')}` as Hex;
  const txHash = await wallet.writeContract({
    address: safe,
    abi: setupAbi,
    functionName: 'execTransaction',
    args: [tx.to, tx.value, tx.data, tx.operation, tx.safeTxGas, tx.baseGas, tx.gasPrice, tx.gasToken, tx.refundReceiver, signatures],
    gas: 2_000_000n,
  });
  const rc = await pub.waitForTransactionReceipt({ hash: txHash });
  if (rc.status !== 'success') throw new Error('execTransaction reverted');
  return txHash;
}

async function readSafeState(safe: Address, guard: Address): Promise<SafeState> {
  const block = await pub.getBlock({ blockTag: 'latest' });
  const blockNumber = block.number;
  const [nonce, onchainOwners, threshold, guardSlot, singletonSlot, proxyCode, cfg, gen, version, fallbackSlot] =
    await Promise.all([
      pub.readContract({ address: safe, abi: safeAbi, functionName: 'nonce', blockNumber }),
      pub.readContract({ address: safe, abi: safeAbi, functionName: 'getOwners', blockNumber }),
      pub.readContract({ address: safe, abi: safeAbi, functionName: 'getThreshold', blockNumber }),
      pub.getStorageAt({ address: safe, slot: '0x4a204f620c8c5ccdca3fd54d003badd85ba500436a431f0cbda4f558c93c34c8', blockNumber }),
      pub.getStorageAt({ address: safe, slot: '0x0000000000000000000000000000000000000000000000000000000000000000', blockNumber }),
      pub.getCode({ address: safe, blockNumber }),
      pub.readContract({ address: guard, abi: guardAbi, functionName: 'config', args: [safe], blockNumber }),
      pub.readContract({ address: guard, abi: guardAbi, functionName: 'generation', args: [safe], blockNumber }),
      pub.readContract({ address: safe, abi: safeAbi, functionName: 'VERSION', blockNumber }).catch(() => null),
      pub.getStorageAt({ address: safe, slot: '0x6c9a6c4a39284e37ed1cf53d337577d14212a4870fb976a4366c693b939918d5', blockNumber }),
    ]);
  const slot = (w: Hex | undefined) => `0x${(w ?? '').replace(/^0x/, '').padStart(64, '0').slice(-40).toLowerCase()}` as Address;
  return {
    nonce: Number(nonce),
    owners: onchainOwners.map((o) => o.toLowerCase() as Address),
    contractOwners: [],
    threshold: Number(threshold),
    version,
    singleton: slot(singletonSlot),
    proxyCodeHash: proxyCode && proxyCode !== '0x' ? keccak256(proxyCode) : null,
    modules: [],
    fallbackHandler: slot(fallbackSlot),
    blockTimestamp: Number(block.timestamp),
    guard: {
      installed: slot(guardSlot),
      cosigner: cfg.cosigner.toLowerCase() as Address,
      policyHash: cfg.policyHash,
      exitDelay: Number(cfg.exitDelay),
      disableAt: Number(cfg.disableAt),
      generation: Number(gen),
    },
  };
}

before(async () => {
  if (!ready) return;
  anvil = spawn('anvil', ['--chain-id', '1', '--port', String(PORT), '--silent'], { stdio: 'ignore' });
  for (let i = 0; i < 50; i++) {
    try {
      await pub.getBlockNumber();
      break;
    } catch {
      await new Promise((r) => setTimeout(r, 100));
    }
  }
  factory = await deployContract('SafeProxyFactory.sol/SafeProxyFactory.json');
  const tmpSafe = await deployContract('Safe.sol/Safe.json');
  const tmpMulti = await deployContract('MultiSendCallOnly.sol/MultiSendCallOnly.json');
  const tmpHandler = await deployContract('CompatibilityFallbackHandler.sol/CompatibilityFallbackHandler.json');
  const tmpGuard = await deployContract('CosignerGuard.sol/CosignerGuard.json');

  await testClient.setCode({ address: CANON_SAFE_141, bytecode: (await pub.getCode({ address: tmpSafe }))! });
  await testClient.setCode({ address: DEFAULT_MULTISEND_CALL_ONLY, bytecode: (await pub.getCode({ address: tmpMulti }))! });
  await testClient.setCode({ address: STOCK_141, bytecode: (await pub.getCode({ address: tmpHandler }))! });
  await testClient.setCode({ address: PROD_GUARD, bytecode: (await pub.getCode({ address: tmpGuard }))! });

  const gateTx = await wallet.sendTransaction({ data: gateInitCode(PROD_GUARD, STOCK_141) });
  const gateRc = await pub.waitForTransactionReceipt({ hash: gateTx });
  await testClient.setCode({ address: GATE_141, bytecode: (await pub.getCode({ address: gateRc.contractAddress! }))! });
});

after(() => {
  anvil?.kill();
});

// ------------------------------------------------------------------ 1. Error sanitization (no RPC key leakage)

test('sanitizeError redacts Alchemy/Infura API keys, basic auth, query keys, and raw RPC URLs', () => {
  const err = new Error(
    'HTTP request failed.\n\nStatus: 502\nURL: https://eth-mainnet.g.alchemy.com/v2/SUPER_SECRET_KEY_123\nDetails: https://mainnet.infura.io/v3/INFURA_SECRET?api_key=MYTOKEN and https://user:pass@rpc.example.com',
  );
  const clean = sanitizeError(err);
  assert.doesNotMatch(clean, /SUPER_SECRET_KEY_123/);
  assert.doesNotMatch(clean, /INFURA_SECRET/);
  assert.doesNotMatch(clean, /MYTOKEN/);
  assert.doesNotMatch(clean, /user:pass/);
  assert.match(clean, /HTTP request failed/);

  const inline = sanitizeError(new Error('failed calling https://base-mainnet.g.alchemy.com/v2/ABC123XYZ: 502'));
  assert.doesNotMatch(inline, /ABC123XYZ/);
  assert.match(inline, /\/v2\/\[redacted\]/);
});

// ------------------------------------------------------------------ 2. Compatibility & plan safety gates

test('assessSafeCompatibility and plan() block unsupported proxies, missing version, EIP-1167 clones, unrelated guards, expired cancel-exit, and flag contract owners', () => {
  assert.equal(supportedSafeVersion('1.1.1'), false);
  assert.equal(supportedSafeVersion('1.2.0'), false);
  assert.equal(supportedSafeVersion('1.3.0'), true);
  assert.equal(supportedSafeVersion('1.3.0+L2'), true);
  assert.equal(supportedSafeVersion('1.4.1'), true);
  assert.equal(supportedSafeVersion('1.5.0+L2'), true);
  assert.equal(supportedSafeVersion('2.0.0'), false);
  assert.equal(Object.keys(SUPPORTED_SINGLETONS).length, 8);
  assert.equal(Object.keys(SUPPORTED_PROXY_CODEHASHES).length, 6);

  const cosigner = '0x1111111111111111111111111111111111111111' as Address;
  const safeAddr = '0x8f2a00000000000000000000000000000000c410' as Address;

  // Missing version fails closed
  const cNoVer = assessSafeCompatibility(
    { version: null, singleton: CANON_SAFE_141, proxyCodeHash: CANON_PROXY_141_HASH, guard: null },
    PROD_GUARD,
    cosigner,
  );
  assert.equal(cNoVer.ok, false);
  assert.equal(cNoVer.unsupportedVersion, true);

  // Zero singleton (e.g. EIP-1167 minimal clone delegating to Safe 1.4.1) fails closed
  const cClone = assessSafeCompatibility(
    { version: '1.4.1', singleton: zeroAddress, proxyCodeHash: `0x${'ab'.repeat(32)}`, guard: null },
    PROD_GUARD,
    cosigner,
  );
  assert.equal(cClone.ok, false);
  assert.equal(cClone.unsupportedSingleton, true);
  assert.equal(cClone.unsupportedProxy, true);

  // Version/singleton mismatch rejected
  const cMismatch = assessSafeCompatibility(
    { version: '1.3.0', singleton: CANON_SAFE_141, proxyCodeHash: CANON_PROXY_141_HASH, guard: null },
    PROD_GUARD,
    cosigner,
  );
  assert.equal(cMismatch.ok, false);

  // Contract-owner threshold flagged explicitly
  const cContractOwner = assessSafeCompatibility(
    {
      version: '1.4.1',
      singleton: CANON_SAFE_141,
      proxyCodeHash: CANON_PROXY_141_HASH,
      owners: [cosigner, VENDOR],
      contractOwners: [VENDOR],
      threshold: 2,
      guard: null,
    },
    PROD_GUARD,
    cosigner,
  );
  assert.equal(cContractOwner.ok, true);
  assert.equal(cContractOwner.requiresContractOwner, true);
  assert.ok(cContractOwner.warnings.some((w) => /smart-contract owner/.test(w)));

  const otherGuard = '0x9999999999999999999999999999999999999999' as Address;
  const row = (over: Partial<SafeRow> = {}): SafeRow => ({
    id: 1,
    chain_id: 1,
    address: safeAddr,
    label: 'T',
    policy: defaultPolicy(1, safeAddr),
    policy_hash: policyHash(defaultPolicy(1, safeAddr)),
    pending_policy: null,
    pending_policy_hash: null,
    cosigner,
    guard: PROD_GUARD,
    template_sha: '0'.repeat(64),
    owners: [cosigner],
    guard_state: null,
    nonce: 0,
    webhook_url: null,
    created_by: cosigner,
    info: { version: '1.4.1', fallbackHandler: STOCK_141 },
    ...over,
  });

  // plan() blocks bad exit delays, pre-1.3.0, unrelated guard install/remove, other cosigner, expired cancel-exit, premature remove
  assert.throws(() => plan('enable', row(), PROD_GUARD, 0), /between 1 and 30/);
  assert.throws(() => plan('enable', row(), PROD_GUARD, 31), /between 1 and 30/);
  assert.throws(() => plan('enable', row({ info: { version: '1.2.0' } }), PROD_GUARD, 7), /1\.3\.0/);
  assert.throws(
    () =>
      plan(
        'enable',
        row({
          guard_state: { installed: otherGuard, cosigner: zeroAddress, policyHash: `0x${'00'.repeat(32)}`, exitDelay: 0, disableAt: 0 },
        }),
        PROD_GUARD,
        7,
      ),
    /Another guard/,
  );
  assert.throws(
    () =>
      plan(
        'remove',
        row({
          guard_state: { installed: otherGuard, cosigner: zeroAddress, policyHash: `0x${'00'.repeat(32)}`, exitDelay: 0, disableAt: 0 },
        }),
        PROD_GUARD,
        7,
      ),
    /different guard/,
  );
  const exitingRow = row({
    guard_state: { installed: PROD_GUARD, cosigner, policyHash: `0x${'11'.repeat(32)}`, exitDelay: 86400, disableAt: 2_000_000_000 },
  });
  assert.throws(() => plan('remove', exitingRow, PROD_GUARD, 7, 1_999_999_999), /exit delay has not passed/);
  assert.equal(plan('remove', exitingRow, PROD_GUARD, 7, 2_000_000_000).steps.length, 2);
  // cancel-exit allowed before disableAt, refused once disableAt has passed (prevents accidental reactivation)
  assert.equal(plan('cancel-exit', exitingRow, PROD_GUARD, 7, 1_999_999_999).steps.length, 1);
  assert.throws(() => plan('cancel-exit', exitingRow, PROD_GUARD, 7, 2_000_000_000), /no active exit timer/);
});

// ------------------------------------------------------------------ 3. Live PreflightHelper + preflightCosigner + Emergency Exit on Anvil

test('preflightEnable, preflightCosigner, and buildEmergencyExit catch misconfigurations and prove full dead-cosigner escape', { skip: !ready }, async () => {
  const safe = await deploySafeProxy(STOCK_141, 100n);
  const policy: Policy = {
    ...defaultPolicy(1, safe),
    native: { symbol: 'ETH', price: { kind: 'fixed', usd: 3000 } },
    tokens: [],
  };
  const pHash = policyHash(policy);
  const fetchToAnvil: typeof fetch = (_url, init) => fetch(RPC, init);
  const runner = localRunner({ fetch: fetchToAnvil });
  const release = currentRelease();
  const { cosigner } = await runner.run({ chainId: 1, safe, guard: PROD_GUARD, release }, { op: 'address' } as any);
  const state = await readSafeState(safe, PROD_GUARD);

  const row: SafeRow = {
    id: 1,
    chain_id: 1,
    address: safe,
    label: 'Preflight Safe',
    policy,
    policy_hash: pHash,
    pending_policy: null,
    pending_policy_hash: null,
    cosigner,
    guard: PROD_GUARD,
    template_sha: release,
    owners: state.owners,
    guard_state: state.guard,
    nonce: state.nonce,
    webhook_url: null,
    created_by: state.owners[0]!,
    info: { version: state.version, singleton: state.singleton, proxyCodeHash: state.proxyCodeHash, fallbackHandler: state.fallbackHandler },
  };
  const built = plan('enable', row, PROD_GUARD, 3, state.blockTimestamp);
  assert.equal(built.steps.length, 3);

  // 1. Strictly rejects non-canonical proxy runtime bytecode unless allowCustomProxy is set (catches EIP-1167 clones!).
  await assert.rejects(
    preflightEnable(pub, {
      safe,
      guard: PROD_GUARD,
      state,
      cosigner,
      policy,
      policyHash: pHash,
      exitDelayDays: 3,
      steps: built.steps,
    }),
    /official SafeProxy runtime bytecode/,
  );

  // 2. Passes with allowCustomProxy (for locally compiled solc 0.8.28 SafeProxy in Anvil).
  await preflightEnable(pub, {
    safe,
    guard: PROD_GUARD,
    state,
    cosigner,
    policy,
    policyHash: pHash,
    exitDelayDays: 3,
    steps: built.steps,
    allowCustomProxy: true,
  });

  // 3. preflightCosigner fails when Infura (2nd RPC provider) is missing -> prevents lockout on 1-provider misconfig!
  await testClient.mine({ blocks: 2 });
  await assert.rejects(
    preflightCosigner(runner, {
      chainId: 1,
      safe,
      guard: PROD_GUARD,
      release,
      expectedCosigner: cosigner,
      policy,
      policyHash: pHash,
      nonce: state.nonce,
      history: [],
      rpc: { alchemy: 'testkey-alchemy' }, // missing infura!
    }),
    /need 2 RPC providers/,
  );

  // 4. preflightCosigner fails when derived cosigner does not match enrolled cosigner!
  await assert.rejects(
    preflightCosigner(runner, {
      chainId: 1,
      safe,
      guard: PROD_GUARD,
      release,
      expectedCosigner: '0x000000000000000000000000000000000000dead',
      policy,
      policyHash: pHash,
      nonce: state.nonce,
      history: [],
      rpc: { alchemy: 'testkey-alchemy', infura: 'testkey-infura' },
    }),
    /derived co-signer key does not match/,
  );

  // 5. preflightCosigner passes when both providers work, feed is valid, and enrolled key matches!
  await preflightCosigner(runner, {
    chainId: 1,
    safe,
    guard: PROD_GUARD,
    release,
    expectedCosigner: cosigner,
    policy,
    policyHash: pHash,
    nonce: state.nonce,
    history: [],
    rpc: { alchemy: 'testkey-alchemy', infura: 'testkey-infura' },
  });

  // 6. Rejects undeployed guard, wrong guard bytecode, and missing SignatureGate.
  await assert.rejects(
    preflightEnable(pub, {
      safe,
      guard: '0x0000000000000000000000000000000000009999',
      state,
      cosigner,
      policy,
      policyHash: pHash,
      exitDelayDays: 3,
      steps: built.steps,
      allowCustomProxy: true,
    }),
    /no deployed code/,
  );
  await assert.rejects(
    preflightEnable(pub, {
      safe,
      guard: DEFAULT_MULTISEND_CALL_ONLY,
      state,
      cosigner,
      policy,
      policyHash: pHash,
      exitDelayDays: 3,
      steps: built.steps,
      allowCustomProxy: true,
    }),
    /does not match verified CosignerGuard bytecode/,
  );

  // 7. Install guard, verify buildEmergencyExit rejects wrong chainId and refuses removing unrelated guards!
  await assert.rejects(buildEmergencyExit(8453, safe, RPC), /RPC chain ID mismatch/);

  // Test unrelated guard on a separate Safe: buildEmergencyExit MUST NOT emit setGuard(0)!
  const safeOther = await deploySafeProxy(STOCK_141, 101n);
  const unrelatedGuard = '0x0000000000000000000000000000000000007777' as Address;
  await testClient.setStorageAt({
    address: safeOther,
    index: '0x4a204f620c8c5ccdca3fd54d003badd85ba500436a431f0cbda4f558c93c34c8',
    value: pad(unrelatedGuard),
  });
  const emUnrelated = await buildEmergencyExit(1, safeOther, RPC);
  assert.equal(emUnrelated.isCosignerGuard, false);
  assert.equal(emUnrelated.unrelatedGuard, unrelatedGuard);
  assert.equal(emUnrelated.exitBatch, null);
  assert.equal(emUnrelated.removeBatch, null);
  assert.equal(emUnrelated.removePreflight.status, 'skipped');

  // 8. Install CosignerGuard on `safe`, then escape offline using buildEmergencyExit (ZERO Cosigner server / ZERO Lit).
  const batch = packPlanBatch(built.steps);
  await execSafeTx(safe, mkTx({ to: batch.to, data: batch.data, operation: batch.operation }, 0n));
  await preflightExit(pub, safe, PROD_GUARD);

  const em1 = await buildEmergencyExit(1, safe, RPC);
  assert.equal(em1.nonce, 1);
  assert.equal(em1.enforcing, true);
  assert.equal(em1.exitPreflight.status, 'passed');
  assert.equal(em1.removePreflight.status, 'skipped');
  assert.equal(em1.restoreHandler, STOCK_141);
  const exitStep = em1.exitBatch!.transactions[0]!;
  await execSafeTx(safe, mkTx({ to: exitStep.to.toLowerCase() as Address, data: exitStep.data as Hex }, 1n));

  // Warp past 3-day exit delay; buildEmergencyExit verifies & generates remove batch.
  await testClient.increaseTime({ seconds: 3 * 86400 + 5 });
  await testClient.mine({ blocks: 1 });
  const em2 = await buildEmergencyExit(1, safe, RPC);
  assert.equal(em2.nonce, 2);
  assert.equal(em2.enforcing, false);
  assert.equal(em2.removePreflight.status, 'passed');
  const remBatch = packPlanBatch(
    em2.removeBatch!.transactions.map((t) => ({ to: t.to.toLowerCase() as Address, data: t.data as Hex })),
  );
  await execSafeTx(safe, mkTx({ to: remBatch.to, data: remBatch.data, operation: remBatch.operation }, 2n));

  const afterState = await readSafeState(safe, PROD_GUARD);
  assert.equal(afterState.guard!.installed, zeroAddress);
  assert.equal(afterState.guard!.cosigner, zeroAddress);
  assert.equal(afterState.fallbackHandler, STOCK_141);
  const beforeVendor = await pub.getBalance({ address: VENDOR });
  await execSafeTx(safe, mkTx({ to: VENDOR, value: parseEther('2') }, 3n));
  assert.equal(await pub.getBalance({ address: VENDOR }), beforeVendor + parseEther('2'));
});

// ------------------------------------------------------------------ 4. Cancel stuck nonce when outflow limit is 100% exhausted

test('owners can cancel a stuck nonce even after exhausting 100% of the daily outflow limit', { skip: !ready }, async () => {
  const safe = await deploySafeProxy(zeroAddress, 200n);
  const policy: Policy = {
    version: 1,
    chainId: 1,
    safe,
    native: { symbol: 'ETH', price: { kind: 'fixed', usd: 3000 } },
    tokens: [],
    allowlist: [{ address: VENDOR, label: 'Vendor', role: 'recipient' }],
    delegatecallTargets: [],
    rules: {
      newRecipientDelay: { hours: 24 },
      outflowLimit: { usd: 3000, windowHours: 24 },
      blockUnknownDelegatecall: true,
      confirmAbove: null,
      authorityDelay: { hours: 48 },
      swapReturns: null,
    },
  };
  const fetchToAnvil: typeof fetch = (_url, init) => fetch(RPC, init);
  const runner = localRunner({ fetch: fetchToAnvil, template: readFileSync('dist/action.template.js', 'utf8') });
  const rpc = { alchemy: 'testkey-alchemy', infura: 'testkey-infura' };
  const { cosigner } = await runner.run({ chainId: 1, safe, guard: PROD_GUARD }, { op: 'address' } as any);

  const executed: { tx: ReturnType<typeof txToJson>; executionTxHash: Hex }[] = [];
  const runAndRecord = async (tx: SafeTx) => {
    const hash = await execSafeTx(safe, tx);
    executed.push({ tx: txToJson(tx), executionTxHash: hash });
    await testClient.mine({ blocks: 2 });
  };

  await runAndRecord(
    mkTx(
      { to: PROD_GUARD, data: encodeFunctionData({ abi: guardAbi, functionName: 'setup', args: [cosigner, policyHash(policy), 86400] }) },
      0n,
    ),
  );
  await runAndRecord(
    mkTx({ to: safe, data: encodeFunctionData({ abi: safeAbi, functionName: 'setGuard', args: [PROD_GUARD] }) }, 1n),
  );

  const spendAll = mkTx({ to: VENDOR, value: parseEther('1') }, 2n);
  const r1 = await runner.run({ chainId: 1, safe, guard: PROD_GUARD }, { tx: txToJson(spendAll), policy, history: executed, rpc });
  assert.equal(r1.verdict.decision, 'sign');
  await wallet.writeContract({
    address: PROD_GUARD,
    abi: guardAbi,
    functionName: 'approve',
    args: [safe, r1.safeTxHash, BigInt(r1.approval!.validUntil), r1.approval!.signature],
  });
  await runAndRecord(spendAll);

  const overLimit = mkTx({ to: VENDOR, value: parseEther('0.1') }, 3n);
  const r2 = await runner.run({ chainId: 1, safe, guard: PROD_GUARD }, { tx: txToJson(overLimit), policy, history: executed, rpc });
  assert.equal(r2.verdict.decision, 'refuse');

  const cancelTx = mkTx({ to: safe, value: 0n, data: '0x' }, 3n);
  const r3 = await runner.run({ chainId: 1, safe, guard: PROD_GUARD }, { tx: txToJson(cancelTx), policy, history: executed, rpc });
  assert.equal(r3.verdict.decision, 'sign');
  assert.ok(r3.approval);
  await wallet.writeContract({
    address: PROD_GUARD,
    abi: guardAbi,
    functionName: 'approve',
    args: [safe, r3.safeTxHash, BigInt(r3.approval!.validUntil), r3.approval!.signature],
  });
  await runAndRecord(cancelTx);
  assert.equal(await pub.readContract({ address: safe, abi: safeAbi, functionName: 'nonce' }), 4n);
});

// ------------------------------------------------------------------ 5. Worker self-healing (policy archive, manual relay, expiry gate, watching-mode preservation)

test('Worker respects watching-mode edits, reconciles manual wallet relays without a server relayer, and preserves renewal threshold on ordinary expiry', async () => {
  const safeAddr = '0x8f2a00000000000000000000000000000000c410' as Address;
  const cosigner = '0x1111111111111111111111111111111111111111' as Address;
  const p1 = defaultPolicy(1, safeAddr);
  const h1 = policyHash(p1);
  const p2 = structuredClone(p1);
  p2.rules.outflowLimit = { usd: 500_000, windowHours: 24 };
  const h2 = policyHash(p2);

  const txObj: SafeTx = mkTx({ to: VENDOR }, 0n);
  const txJson = txToJson(txObj);
  const hash = safeTxHash(1, safeAddr, txObj);
  const nowSec = Math.floor(Date.now() / 1000);

  let mode: 'watching-exited' | 'enforcing-manual-relay' | 'enforcing-expired-low-conf' = 'watching-exited';
  let recoveredCalls = 0;
  let evaluated = 0;
  let manualReconciled = 0;

  const txRow: any = {
    id: 1,
    safe_tx_hash: hash,
    nonce: 0,
    tx: txJson,
    confirmations: 0, // 0 of 3 owners signed
    decision: 'sign',
    result: { approval: { validUntil: nowSec + 3600, signature: `0x${'11'.repeat(65)}` } },
    first_seen: null,
    policy_hash: h1,
    evaluated_at: new Date(),
    eval_error: null,
    approval_tx: null,
    approval_error: null,
    notified: null,
    created_at: new Date(),
  };

  const fakeDb = {
    query: async (sql: string) => {
      if (sql.includes('from policy_versions')) return { rows: [{ policy: p1 }], rowCount: 1 };
      if (sql.includes('pending_policy = coalesce')) {
        recoveredCalls++;
        return { rows: [], rowCount: 1 };
      }
      if (sql.includes("from transactions where safe_id = $1 and status = 'queued' order by nonce")) {
        return { rows: [txRow], rowCount: 1 };
      }
      if (sql.includes("set approval_tx = 'already'")) {
        manualReconciled++;
        txRow.approval_tx = 'already';
        return { rows: [], rowCount: 1 };
      }
      return { rows: [], rowCount: 0 };
    },
  } as any;

  const fakeSts = {
    pending: async () => [{ safeTxHash: hash, tx: txJson, confirmations: [], submissionDate: new Date().toISOString() }],
    executedSince: async () => [],
    recentExecuted: async () => [],
    priorPayment: async () => null,
  } as any;
  const fakeRunner = {
    kind: 'local',
    run: async () => {
      evaluated++;
      return {
        safeTxHash: hash,
        verdict: { decision: 'sign', reasons: [], holdUntil: null, outflowUsd: 0 },
        approval: { validUntil: nowSec + 3600, signature: `0x${'22'.repeat(65)}` },
      };
    },
  } as any;

  const fakeChain = {
    relayerAddress: null, // NO server relayer configured!
    safeState: async () => ({
      nonce: 0,
      owners: [cosigner, VENDOR, '0x0000000000000000000000000000000000003333'],
      contractOwners: [],
      threshold: 3,
      version: '1.4.1',
      singleton: CANON_SAFE_141,
      proxyCodeHash: CANON_PROXY_141_HASH,
      modules: [],
      fallbackHandler: zeroAddress,
      blockTimestamp: nowSec,
      guard:
        mode === 'watching-exited'
          ? { installed: zeroAddress, cosigner, policyHash: h1, exitDelay: 86400, disableAt: nowSec - 100, generation: 1 }
          : { installed: PROD_GUARD, cosigner, policyHash: h1, exitDelay: 86400, disableAt: 0, generation: 1 },
    }),
    windowStartNonce: async () => 0,
    isApprovedOnchain: async () => mode === 'enforcing-manual-relay',
  } as any;

  const safeRow: SafeRow = {
    id: 1,
    chain_id: 1,
    address: safeAddr,
    label: 'Treasury',
    policy: p2,
    policy_hash: h2,
    pending_policy: null,
    pending_policy_hash: null,
    cosigner,
    guard: PROD_GUARD,
    template_sha: '0'.repeat(64),
    owners: [cosigner],
    guard_state: null,
    nonce: 0,
    webhook_url: null,
    created_by: cosigner,
    info: null,
  };

  const worker = new Worker(fakeDb, fakeSts, fakeRunner, fakeChain, {
    rpc: {},
    recheckSeconds: 900,
    publicOrigin: 'https://cosigner.litprotocol.com',
  });

  // Case A: Watching mode after exit — old guard config still has h1, MUST NOT overwrite user's new edit p2!
  await worker.pollSafe(safeRow);
  assert.equal(recoveredCalls, 0, 'archived policy must NEVER overwrite watching-mode edits');

  // Case B: Enforcing with NO server relayer, owner manually posted approval on-chain -> worker reconciles to 'already'!
  mode = 'enforcing-manual-relay';
  evaluated = 0;
  await worker.pollSafe({ ...safeRow, policy: p1, policy_hash: h1 });
  assert.equal(manualReconciled, 1, 'manual wallet relay must reconcile even without server relayer');
  assert.equal(txRow.approval_tx, 'already');
  assert.equal(evaluated, 0);

  // Case C: Ordinary expiry with 0 of 3 confirmations -> drift check must NOT bypass threshold - 1 renewal rule!
  mode = 'enforcing-expired-low-conf';
  txRow.result.approval.validUntil = nowSec - 60; // expired naturally
  txRow.evaluated_at = new Date();
  await worker.pollSafe({ ...safeRow, policy: p1, policy_hash: h1 });
  assert.equal(evaluated, 0, 'expired approval with 0/3 confirmations must NOT trigger premature renewal');
});

// ------------------------------------------------------------------ 6. Real PostgreSQL migration & policy_versions recovery integration test

test(
  'real PostgreSQL migrations 001–006 and policy_versions recovery preserve concurrent edits',
  { skip: !pgReady && !process.env.CI },
  async () => {
    const dbName = `cosigner_safety_${process.pid}_${Date.now()}`;
    execFileSync('createdb', [...pgCliArgs, dbName]);
    const db = connect(pgUrlFor(dbName));
    try {
      await migrate(db);
      const safeAddr = '0x8f2a00000000000000000000000000000000c410' as Address;
      const cosigner = '0x1111111111111111111111111111111111111111' as Address;
      const p1 = defaultPolicy(1, safeAddr);
      const h1 = policyHash(p1);
      const p2 = structuredClone(p1);
      p2.rules.outflowLimit = { usd: 500_000, windowHours: 24 };
      const h2 = policyHash(p2);

      // Archive p1, then edit safes.policy to p2 (simulating user editing rules while install tx with h1 was in Safe queue).
      await db.query(
        'insert into policy_versions (chain_id, address, policy_hash, policy) values ($1, $2, $3, $4)',
        [1, safeAddr, h1, p1],
      );
      const inserted = await db.query<SafeRow>(
        `insert into safes (chain_id, address, label, policy, policy_hash, cosigner, owners, guard, template_sha)
         values ($1, $2, $3, $4, $5, $6, $7, $8, $9) returning *`,
        [1, safeAddr, 'PG Test', p2, h2, cosigner, [cosigner], PROD_GUARD, '0'.repeat(64)],
      );
      await db.query(
        'insert into policy_versions (chain_id, address, policy_hash, policy) values ($1, $2, $3, $4)',
        [1, safeAddr, h2, p2],
      );

      const nowSec = Math.floor(Date.now() / 1000);
      const worker = new Worker(
        db,
        { pending: async () => [], executedSince: async () => [], recentExecuted: async () => [], priorPayment: async () => null } as any,
        { kind: 'local', run: async () => { throw new Error('unused'); } } as any,
        {
          relayerAddress: null,
          safeState: async () => ({
            nonce: 0,
            owners: [cosigner],
            contractOwners: [],
            threshold: 1,
            version: '1.4.1',
            singleton: CANON_SAFE_141,
            proxyCodeHash: CANON_PROXY_141_HASH,
            modules: [],
            fallbackHandler: zeroAddress,
            blockTimestamp: nowSec,
            guard: { installed: PROD_GUARD, cosigner, policyHash: h1, exitDelay: 86400, disableAt: 0, generation: 1 },
          }),
          windowStartNonce: async () => 0,
          isApprovedOnchain: async () => true,
        } as any,
        { rpc: {}, recheckSeconds: 900, publicOrigin: 'https://cosigner.litprotocol.com' },
      );

      await worker.pollSafe(inserted.rows[0]!);
      const after = (await db.query<SafeRow>('select * from safes where id = $1', [inserted.rows[0]!.id])).rows[0]!;
      assert.equal(after.policy_hash, h1, 'active policy must recover archived h1 matching on-chain guard');
      assert.equal(after.pending_policy_hash, h2, 'newer draft edit h2 must be preserved as pending_policy');
    } finally {
      await db.end();
      execFileSync('dropdb', [...pgCliArgs, '--force', dbName]);
    }
  },
);

// ------------------------------------------------------------------ 7. Opus 5.6 regression tests

test('guard registry covers all 4 shipped guards, EIP-7702, Safe 1.1.0 proxy, revert preservation, secret redaction, and renewal reconciliation', async () => {
  const V2 = '0x95f651dfcc1037bfd1f63ff9d0229b88ca8f5167' as Address;
  const V3 = '0x72f6b6b2388be86137012d7e51b97294bda87490' as Address;

  // All 4 shipped guards recognized; only v4 has disable().
  assert.equal(Object.keys(KNOWN_GUARDS).length, 4);
  for (const g of [LEGACY_GUARD, V2, V3]) {
    assert.equal(isKnownGuard(g), true);
    assert.equal(isLegacyGuard(g), true);
    assert.equal(guardHasDisable(g), false);
  }
  assert.equal(isKnownGuard(PROD_GUARD), true);
  assert.equal(isLegacyGuard(PROD_GUARD), false);
  assert.equal(guardHasDisable(PROD_GUARD), true);

  // Safe 1.1.0 proxy hash recognized.
  assert.equal(
    SUPPORTED_PROXY_CODEHASHES['0xd8724d863b8d429d28fc17e2e2f847118c297b4d9c7ec76ef9f8a31328762986'],
    'SafeProxy 1.1.0',
  );

  // EIP-7702 delegation designator treated as EOA, not contract owner.
  assert.equal(isEip7702Delegation(`0xef0100${'ab'.repeat(20)}`), true);
  assert.equal(isEip7702Delegation('0x6080604052'), false);

  // unknownOwnerCodes triggers threshold warning when needed to reach threshold.
  const compatUnknown = assessSafeCompatibility(
    {
      version: '1.4.1',
      singleton: CANON_SAFE_141,
      proxyCodeHash: CANON_PROXY_CODEHASH_110(),
      owners: [owners[0]!.address.toLowerCase() as Address, owners[1]!.address.toLowerCase() as Address],
      contractOwners: [],
      unknownOwnerCodes: [owners[1]!.address.toLowerCase() as Address],
      threshold: 2,
      guard: { installed: zeroAddress, cosigner: zeroAddress, policyHash: pad('0x0'), exitDelay: 0, disableAt: 0 },
    },
    PROD_GUARD,
  );
  assert.equal(compatUnknown.ok, true);
  assert.ok(compatUnknown.warnings.some((w) => /Could not verify on-chain bytecode/i.test(w)));

  // Legacy v3 guard flagged as legacyGuardInstalled and remove plan omits disable() while restoring v3 SignatureGate!
  const safeAddr = '0x8f2a00000000000000000000000000000000c410' as Address;
  const v3Gate = gateAddress(V3, STOCK_141);
  assert.deepEqual(findBlockedGate(v3Gate, PROD_GUARD), { guard: V3, restore: STOCK_141 });
  const compatV3 = assessSafeCompatibility(
    {
      version: '1.4.1',
      singleton: CANON_SAFE_141,
      proxyCodeHash: CANON_PROXY_141_HASH,
      guard: { installed: V3, cosigner: zeroAddress, policyHash: pad('0x0'), exitDelay: 0, disableAt: 0 },
    },
    PROD_GUARD,
  );
  assert.equal(compatV3.legacyGuardInstalled, true);
  assert.equal(compatV3.installedGuardLabel, 'CosignerGuard v3 (legacy)');

  const basePolicy = defaultPolicy(1, safeAddr);
  const v3Remove = plan(
    'remove',
    {
      id: 1,
      chain_id: 1,
      address: safeAddr,
      label: null,
      policy: basePolicy,
      policy_hash: policyHash(basePolicy),
      pending_policy: null,
      pending_policy_hash: null,
      cosigner: owners[0]!.address.toLowerCase() as Address,
      guard: V3,
      template_sha: '0'.repeat(64),
      owners: [owners[0]!.address.toLowerCase() as Address],
      guard_state: { installed: V3, cosigner: owners[0]!.address.toLowerCase() as Address, policyHash: policyHash(basePolicy), exitDelay: 86400, disableAt: 100 },
      nonce: 0,
      webhook_url: null,
      created_by: null,
      info: { fallbackHandler: v3Gate, version: '1.4.1' },
    },
    V3,
    7,
    200,
  );
  assert.equal(v3Remove.steps.length, 2, 'v3 remove must include setGuard(0) + restore handler and OMIT disable()');
  assert.ok(v3Remove.steps.every((s) => !s.data.startsWith('0x2f2770db')), 'must not call disable() on v3 guard');
  assert.ok(v3Remove.steps.some((s) => s.data.startsWith('0xf08a0323')), 'must restore v3 SignatureGate');

  // sanitizeError preserves decoded EVM revert error name AND redacts JSON/Bearer/exact secrets.
  const viemRevert = Object.assign(new Error('The contract function "approve" reverted.\nDetails: raw'), {
    shortMessage: 'The contract function "approve" reverted.',
    cause: { data: { errorName: 'BadSignature' } },
  });
  assert.match(sanitizeError(viemRevert), /BadSignature/);
  const jsonLeak = sanitizeError(
    new Error('failed {"alchemy":"SECRET_VAL_999","authorization":"Bearer TOK_ABCDEF12345"} https://my.rpc/custom-token-xyz'),
    300,
    ['https://my.rpc/custom-token-xyz'],
  );
  assert.doesNotMatch(jsonLeak, /SECRET_VAL_999|TOK_ABCDEF12345|custom-token-xyz/);

  // preflightCosigner with ignorePolicyMismatch: passes on policy mismatch alone, fails when facts fail (>40 txs)!
  const pHash = policyHash(basePolicy);
  const cosigner = owners[0]!.address.toLowerCase() as Address;
  const mockRunner = (reasons: { rule: string; level: string; message: string }[]) => ({
    kind: 'local' as const,
    run: async () => ({
      cosigner,
      chainId: 1,
      safe: safeAddr,
      safeTxHash: pad('0x1'),
      policyHash: pHash,
      blockNumber: '100',
      enforcing: true,
      verdict: { decision: 'refuse' as const, reasons: reasons as any, holdUntil: null, outflowUsd: 0 },
      effects: [],
      approval: null,
      firstSeen: null,
      verdictSignature: '0x1234' as Hex,
    }),
  });
  await preflightCosigner(
    mockRunner([{ rule: 'policy', level: 'refuse', message: 'The policy supplied is not the one this Safe registered on-chain.' }]),
    { chainId: 1, safe: safeAddr, guard: PROD_GUARD, release: '0'.repeat(64), expectedCosigner: cosigner, policy: basePolicy, policyHash: pHash, nonce: 0, history: [], rpc: {}, ignorePolicyMismatch: true },
  );
  await assert.rejects(
    preflightCosigner(
      mockRunner([
        { rule: 'facts', level: 'refuse', message: 'The Safe executed 41 transactions in the window (limit 40), so recent outflow cannot be confirmed.' },
        { rule: 'policy', level: 'refuse', message: 'The policy supplied is not the one this Safe registered on-chain.' },
      ]),
      { chainId: 1, safe: safeAddr, guard: PROD_GUARD, release: '0'.repeat(64), expectedCosigner: cosigner, policy: basePolicy, policyHash: pHash, nonce: 0, history: [], rpc: {}, ignorePolicyMismatch: true },
    ),
    /41 transactions in the window/,
  );

  // Worker renewal regression: old on-chain approval T_old < T_new must NOT mark renewed tx as 'already'!
  const nowSec = Math.floor(Date.now() / 1000);
  const oldUntil = nowSec + 120;
  const newUntil = nowSec + 86400;
  let relayedNew = 0;
  let markedAlready = 0;
  const sampleTx = {
    to: VENDOR,
    value: '1',
    data: '0x' as Hex,
    operation: 0 as const,
    safeTxGas: '0',
    baseGas: '0',
    gasPrice: '0',
    gasToken: zeroAddress,
    refundReceiver: zeroAddress,
    nonce: '0',
  };
  const hTx = safeTxHash(1, safeAddr, { ...sampleTx, value: 1n, safeTxGas: 0n, baseGas: 0n, gasPrice: 0n, nonce: 0n });
  const renewalRow: any = {
    id: 1,
    safe_tx_hash: hTx,
    nonce: 0,
    tx: sampleTx,
    confirmations: 2,
    decision: 'sign',
    result: { verdict: { decision: 'sign', reasons: [], holdUntil: null, outflowUsd: 0 }, approval: { signature: '0x1234', validUntil: newUntil } },
    first_seen: null,
    policy_hash: pHash,
    evaluated_at: new Date(),
    eval_error: null,
    approval_tx: null, // cleared for renewal relay
    approval_error: null,
    notified: null,
    created_at: new Date(),
  };
  const renewalWorker = new Worker(
    {
      query: async (sql: string) => {
        if (sql.includes("set approval_tx = 'already'")) markedAlready++;
        if (sql.includes('from transactions where safe_id = $1 and status = \'queued\' and nonce = $2')) return { rows: [renewalRow], rowCount: 1 };
        if (sql.includes('from transactions where safe_id = $1 and status = \'queued\' order by nonce')) return { rows: [renewalRow], rowCount: 1 };
        return { rows: [], rowCount: 1 };
      },
    } as any,
    {
      pending: async () => [{ safeTxHash: hTx, tx: sampleTx, confirmations: [{ owner: cosigner, submissionDate: new Date().toISOString() }, { owner: VENDOR, submissionDate: new Date().toISOString() }], confirmationsRequired: 2, submissionDate: new Date().toISOString(), executionDate: null, transactionHash: null, isExecuted: false, isSuccessful: null, proposer: null, origin: null }],
      executedSince: async () => [],
      recentExecuted: async () => [],
      priorPayment: async () => null,
    } as any,
    { kind: 'local', run: async () => { throw new Error('should not re-eval'); } } as any,
    {
      relayerAddress: cosigner,
      safeState: async () => ({
        nonce: 0,
        owners: [cosigner, VENDOR],
        contractOwners: [],
        threshold: 2,
        version: '1.4.1',
        singleton: CANON_SAFE_141,
        proxyCodeHash: CANON_PROXY_141_HASH,
        modules: [],
        fallbackHandler: zeroAddress,
        blockTimestamp: nowSec,
        guard: { installed: PROD_GUARD, cosigner, policyHash: pHash, exitDelay: 86400, disableAt: 0, generation: 1 },
      }),
      isApprovedOnchain: async (_c: number, _g: Address, _s: Address, _h: Hex, minUntil: number) => oldUntil >= minUntil,
      relayApproval: async () => {
        relayedNew++;
        return pad('0xbeef');
      },
    } as any,
    { rpc: {}, recheckSeconds: 900, publicOrigin: 'https://cosigner.litprotocol.com' },
  );
  await renewalWorker.pollSafe({
    id: 1,
    chain_id: 1,
    address: safeAddr,
    label: null,
    policy: basePolicy,
    policy_hash: pHash,
    pending_policy: null,
    pending_policy_hash: null,
    cosigner,
    guard: PROD_GUARD,
    template_sha: '0'.repeat(64),
    owners: [cosigner, VENDOR],
    guard_state: null,
    nonce: 0,
    webhook_url: null,
    created_by: null,
    info: null,
  });
  assert.equal(markedAlready, 0, 'still-live older approval must NOT mark renewal as already relayed');
  assert.equal(relayedNew, 1, 'renewal approval MUST be relayed when on-chain approvedUntil < new validUntil');

  // emergency-exit CLI works even when invoked via a path containing spaces!
  const spaceDir = join(tmpdir(), `cosigner space test ${process.pid}`);
  mkdirSync(spaceDir, { recursive: true });
  try {
    const linkPath = join(spaceDir, 'emergency-exit.ts');
    symlinkSync(join(process.cwd(), 'scripts/emergency-exit.ts'), linkPath);
    const run = spawnSync(process.execPath, ['--import', 'tsx', linkPath], { encoding: 'utf8' });
    assert.equal(run.status, 1, 'CLI must execute (exit 1 on missing args) even when path contains spaces');
    assert.match(run.stderr, /Usage: npm run emergency-exit/);
  } finally {
    rmSync(spaceDir, { recursive: true, force: true });
  }
});

function CANON_PROXY_CODEHASH_110(): Hex {
  return '0xd8724d863b8d429d28fc17e2e2f847118c297b4d9c7ec76ef9f8a31328762986';
}

// ------------------------------------------------------------------ 8. Real PostgreSQL-backed HTTP API integration tests

test(
  'HTTP API routes enforce fail-closed DELETE, legacy guard exit/remove, policy preflight, exit availability on RPC outage, rate limits, and policy_versions cap',
  { skip: !pgReady && !process.env.CI },
  async () => {
    const dbName = `cosigner_http_${process.pid}_${Date.now()}`;
    execFileSync('createdb', [...pgCliArgs, dbName]);
    const db = connect(pgUrlFor(dbName));
    let server: ReturnType<typeof createCosignerServer> | null = null;
    try {
      await migrate(db);
      const safeAddr = '0x8f2a00000000000000000000000000000000c410' as Address;
      const ownerAddr = owners[0]!.address.toLowerCase() as Address;
      const cosigner = '0x1111111111111111111111111111111111111111' as Address;
      const V3 = '0x72f6b6b2388be86137012d7e51b97294bda87490' as Address;
      const nowSec = Math.floor(Date.now() / 1000);
      const basePolicy = defaultPolicy(1, safeAddr);
      const baseHash = policyHash(basePolicy);

      // Mutable mock state driving live onchain/STS/runner responses.
      let ownersReadFail = false;
      let stateReadFail = false;
      let safeNonce = 5;
      let installedGuard: Address = zeroAddress;
      let installedV3DisableAt = 0;
      let guardConfiguredCosigner: Address = zeroAddress;
      let guardDisableAt = 0;
      let guardPolicyHash: Hex = pad('0x0');
      let queuedPending: any[] = [];
      let runnerDecision: 'sign' | 'policy-only-mismatch' | 'facts-41-txs' = 'sign';

      const mockChainView = {
        relayerAddress: null,
        client: () => ({
          getCode: async () => '0x',
          readContract: async () => { throw new Error('unexpected rpc'); },
          request: async () => { throw new Error('overrides unsupported'); },
        }),
        owners: async () => {
          if (ownersReadFail) throw new Error('RPC outage');
          return [ownerAddr];
        },
        safeState: async (): Promise<SafeState> => {
          if (stateReadFail) throw new Error('Alchemy HTTP 502 /v2/SECRET_KEY_12345');
          const isV3 = installedGuard === V3;
          return {
            nonce: safeNonce,
            owners: [ownerAddr],
            contractOwners: [],
            unknownOwnerCodes: [],
            threshold: 1,
            version: '1.4.1',
            singleton: CANON_SAFE_141,
            proxyCodeHash: CANON_PROXY_141_HASH,
            modules: [],
            fallbackHandler: isV3 ? gateAddress(V3, STOCK_141) : zeroAddress,
            blockTimestamp: nowSec,
            guard: {
              installed: installedGuard,
              cosigner: guardConfiguredCosigner,
              policyHash: guardPolicyHash,
              exitDelay: 86400,
              disableAt: guardDisableAt,
              generation: 1,
              ...(isV3
                ? {
                    installedConfig: {
                      cosigner: '0xdead000000000000000000000000000000000000' as Address,
                      policyHash: baseHash,
                      exitDelay: 86400,
                      disableAt: installedV3DisableAt,
                    },
                  }
                : {}),
            },
          };
        },
        windowStartNonce: async () => 5,
        isApprovedOnchain: async () => false,
      } as any;

      const mockSts = {
        info: async () => null,
        pending: async () => queuedPending,
        executedSince: async () => [],
        recentExecuted: async () => [],
        priorPayment: async () => null,
      } as any;

      const mockRunner = {
        kind: 'local' as const,
        run: async (_target: any, params: any) => {
          if (params.op === 'address') return { cosigner, chainId: 1, safe: safeAddr };
          const pHash = policyHash(params.policy);
          if (runnerDecision === 'facts-41-txs') {
            return {
              cosigner,
              chainId: 1,
              safe: safeAddr,
              safeTxHash: pad('0x1'),
              policyHash: pHash,
              blockNumber: '100',
              enforcing: true,
              verdict: {
                decision: 'refuse',
                reasons: [
                  { rule: 'facts', level: 'refuse', message: 'The Safe executed 41 transactions in the window (limit 40), so recent outflow cannot be confirmed.' },
                ],
                holdUntil: null,
                outflowUsd: 0,
              },
              effects: [],
              approval: null,
              firstSeen: null,
              verdictSignature: '0x1234' as Hex,
            };
          }
          if (runnerDecision === 'policy-only-mismatch') {
            return {
              cosigner,
              chainId: 1,
              safe: safeAddr,
              safeTxHash: pad('0x1'),
              policyHash: pHash,
              blockNumber: '100',
              enforcing: true,
              verdict: {
                decision: 'refuse',
                reasons: [{ rule: 'policy', level: 'refuse', message: 'The policy supplied is not the one this Safe registered on-chain.' }],
                holdUntil: null,
                outflowUsd: 0,
              },
              effects: [],
              approval: null,
              firstSeen: null,
              verdictSignature: '0x1234' as Hex,
            };
          }
          return {
            cosigner,
            chainId: 1,
            safe: safeAddr,
            safeTxHash: pad('0x1'),
            policyHash: pHash,
            blockNumber: '100',
            enforcing: false,
            verdict: { decision: 'sign', reasons: [], holdUntil: null, outflowUsd: 0 },
            effects: [],
            approval: null,
            firstSeen: null,
            verdictSignature: '0x1234' as Hex,
          };
        },
      } as any;

      const origin = new URL('http://127.0.0.1');
      const auth = new Auth(db, 'test-admin-secret-token', origin);
      const worker = new Worker(db, mockSts, mockRunner, mockChainView, {
        rpc: { alchemy: 'fakekey1234', infura: 'fakekey5678' },
        recheckSeconds: 900,
        publicOrigin: origin.origin,
      });

      server = createCosignerServer({
        db,
        auth,
        sts: mockSts,
        runner: mockRunner,
        chainView: mockChainView,
        worker,
        origin,
        guards: { 1: PROD_GUARD, 8453: PROD_GUARD, 42161: PROD_GUARD },
        rpc: { alchemy: 'fakekey1234', infura: 'fakekey5678' },
        pollSeconds: 300,
        maxSafesPerOwner: 5,
        maxSafesTotal: 1,
        scanDailyLimit: 300,
        leadsWebhook: null,
        watchHealth: new WatchHealth('', 300),
        limits: { planPerSafe: 5, policyPerSafe: 30 },
        maxPolicyVersionsPerSafe: 5,
      });

      await new Promise<void>((resolve) => server!.listen(0, '127.0.0.1', resolve));
      const { port } = server.address() as AddressInfo;
      const baseUrl = `http://127.0.0.1:${port}`;
      // Create a real owner session in Postgres so owner-only checks (like verifyLiveOwner) execute!
      const sid = 'test-owner-session-id';
      const sidHash = createHash('sha256').update(sid).digest('hex');
      await db.query(`insert into sessions (token_hash, address, expires_at) values ($1, $2, now() + interval '1 hour')`, [sidHash, ownerAddr]);
      const ownerHeaders = {
        cookie: `cosigner_session=${sid}`,
        origin: origin.origin,
        'content-type': 'application/json',
      };

      // Insert enrolled Safe
      const ins = await db.query<SafeRow>(
        `insert into safes (chain_id, address, label, policy, policy_hash, cosigner, owners, guard, template_sha)
         values ($1, $2, $3, $4, $5, $6, $7, $8, $9) returning *`,
        [1, safeAddr, 'HTTP Safe', basePolicy, baseHash, cosigner, [ownerAddr], PROD_GUARD, currentRelease()],
      );
      const safeId = ins.rows[0]!.id;

      // 1. DELETE fails closed (503) on live ownership RPC outage
      ownersReadFail = true;
      const delOwnFail = await fetch(`${baseUrl}/api/safes/${safeId}`, { method: 'DELETE', headers: ownerHeaders });
      assert.equal(delOwnFail.status, 503);
      ownersReadFail = false;

      // 2. DELETE fails closed (503) on live guard read outage (and never leaks SECRET_KEY_12345)
      stateReadFail = true;
      const delStateFail = await fetch(`${baseUrl}/api/safes/${safeId}`, { method: 'DELETE', headers: ownerHeaders });
      assert.equal(delStateFail.status, 503);
      assert.doesNotMatch(await delStateFail.text(), /SECRET_KEY_12345/);

      // 3. GET /plan/exit STILL succeeds (200) with unavailable preflight even when RPC is down!
      const exitDown = await fetch(`${baseUrl}/api/safes/${safeId}/plan/exit`, { headers: ownerHeaders });
      assert.equal(exitDown.status, 200);
      const exitDownJson: any = await exitDown.json();
      assert.equal(exitDownJson.steps[0].data, '0x23dc6d9a');
      assert.equal(exitDownJson.preflight.status, 'unavailable');
      stateReadFail = false;

      // 4. Legacy v3 guard installed: DELETE returns 409; plan/exit targets v3; plan/remove targets v3 & omits disable()
      installedGuard = V3;
      const delV3 = await fetch(`${baseUrl}/api/safes/${safeId}`, { method: 'DELETE', headers: ownerHeaders });
      assert.equal(delV3.status, 409);

      const exitV3 = await fetch(`${baseUrl}/api/safes/${safeId}/plan/exit`, { headers: ownerHeaders });
      assert.equal(exitV3.status, 200);
      const exitV3Json: any = await exitV3.json();
      assert.equal(exitV3Json.steps[0].to.toLowerCase(), V3, 'exit must target installed legacy v3 guard');

      // 5. Enforcing v4 guard: PUT /policy and GET /plan/policy reject 41-tx window and accept valid policy-only mismatch
      installedGuard = PROD_GUARD;
      guardConfiguredCosigner = cosigner;
      guardPolicyHash = baseHash;
      guardDisableAt = 0;

      const badPolicy = structuredClone(basePolicy);
      badPolicy.rules.outflowLimit = { usd: 250_000, windowHours: 168 };
      runnerDecision = 'facts-41-txs';
      const putBad = await fetch(`${baseUrl}/api/safes/${safeId}/policy`, {
        method: 'PUT',
        headers: ownerHeaders,
        body: JSON.stringify(badPolicy),
      });
      assert.equal(putBad.status, 400);
      assert.match(await putBad.text(), /41 transactions in the window/);

      // Valid pending policy passes PUT (ignoring expected policy-hash mismatch) and passes GET /plan/policy!
      const goodPolicy = structuredClone(basePolicy);
      goodPolicy.rules.outflowLimit = { usd: 100_000, windowHours: 24 };
      runnerDecision = 'policy-only-mismatch';
      const putGood = await fetch(`${baseUrl}/api/safes/${safeId}/policy`, {
        method: 'PUT',
        headers: ownerHeaders,
        body: JSON.stringify(goodPolicy),
      });
      assert.equal(putGood.status, 200);

      const planPol = await fetch(`${baseUrl}/api/safes/${safeId}/plan/policy`, { headers: ownerHeaders });
      assert.equal(planPol.status, 200);

      // If the Safe executes another transaction (nonce advances -> >40 txs in window) before owner
      // downloads plan/policy, cache key invalidates and plan/policy rejects with 400!
      safeNonce = 6;
      runnerDecision = 'facts-41-txs';
      const planPolFail = await fetch(`${baseUrl}/api/safes/${safeId}/plan/policy`, { headers: ownerHeaders });
      assert.equal(planPolFail.status, 400);

      // 6. Expired cancel-exit rejected (400)
      guardDisableAt = nowSec - 10;
      const cancelExp = await fetch(`${baseUrl}/api/safes/${safeId}/plan/cancel-exit`, { headers: ownerHeaders });
      assert.equal(cancelExp.status, 400);

      // 7. plan rate limit triggers 429 on repeated non-exit plan requests
      for (let i = 0; i < 6; i++) {
        await fetch(`${baseUrl}/api/safes/${safeId}/plan/cancel-exit`, { headers: ownerHeaders });
      }
      const rateLimited = await fetch(`${baseUrl}/api/safes/${safeId}/plan/cancel-exit`, { headers: ownerHeaders });
      assert.equal(rateLimited.status, 429);
      // Emergency exit is NEVER rate limited!
      const exitStillOk = await fetch(`${baseUrl}/api/safes/${safeId}/plan/exit`, { headers: ownerHeaders });
      assert.equal(exitStillOk.status, 200);

      // 8. policy_versions cap keeps archived rows bounded per Safe
      installedGuard = zeroAddress;
      guardConfiguredCosigner = zeroAddress;
      runnerDecision = 'sign';
      for (let i = 1; i <= 8; i++) {
        const p = structuredClone(basePolicy);
        p.rules.outflowLimit = { usd: 100_000 + i * 1000, windowHours: 24 };
        const r = await fetch(`${baseUrl}/api/safes/${safeId}/policy`, {
          method: 'PUT',
          headers: ownerHeaders,
          body: JSON.stringify(p),
        });
        assert.equal(r.status, 200);
      }
      const pvCount = await db.query<{ n: number }>('select count(*)::int as n from policy_versions where chain_id = 1 and address = $1', [safeAddr]);
      assert.ok(pvCount.rows[0]!.n <= 5, `expected policy_versions capped at <= 5, got ${pvCount.rows[0]!.n}`);

      // 9. Queued setGuard(PROD_GUARD) tx blocks DELETE with 409 unless ?ackQueued=1
      queuedPending = [
        {
          safeTxHash: pad('0x99'),
          tx: {
            to: safeAddr,
            value: '0',
            data: encodeFunctionData({ abi: safeAbi, functionName: 'setGuard', args: [PROD_GUARD] }),
            operation: 0,
            safeTxGas: '0',
            baseGas: '0',
            gasPrice: '0',
            gasToken: zeroAddress,
            refundReceiver: zeroAddress,
            nonce: String(safeNonce),
          },
          confirmations: [],
          confirmationsRequired: 1,
          submissionDate: new Date().toISOString(),
          executionDate: null,
          transactionHash: null,
          isExecuted: false,
          isSuccessful: null,
          proposer: null,
          origin: null,
        },
      ];
      const delQueued = await fetch(`${baseUrl}/api/safes/${safeId}`, { method: 'DELETE', headers: ownerHeaders });
      assert.equal(delQueued.status, 409);

      const delAck = await fetch(`${baseUrl}/api/safes/${safeId}?ackQueued=1`, { method: 'DELETE', headers: ownerHeaders });
      assert.equal(delAck.status, 200);

      queuedPending = [];
      installedGuard = zeroAddress;
      const enroll = (address: string) => fetch(`${baseUrl}/api/safes`, {
        method: 'POST', headers: ownerHeaders, body: JSON.stringify({ chainId: 1, address }),
      });
      const candidates = [safeAddr, ownerAddr];
      const responses = await Promise.all(candidates.map(enroll));
      assert.deepEqual(responses.map((r) => r.status).sort(), [200, 429]);
      const existing = candidates[responses.findIndex((r) => r.ok)]!;
      assert.equal((await enroll(existing)).status, 200, 're-enrollment still works at capacity');
      assert.equal((await fetch(`${baseUrl}/api/admin/quota`, { headers: ownerHeaders })).status, 404);
      const usage = await fetch(`${baseUrl}/api/admin/quota`, { headers: { authorization: 'Bearer test-admin-secret-token' } });
      assert.equal((await usage.json()).enrolled, 1);

      // Previously cached and incomplete reports must not mask a recovered provider.
      let reads = 0;
      mockChainView.client = () => ({
        async readContract({ functionName }: { functionName: string }) {
          if (functionName === 'getOwners') {
            reads++;
            return [ownerAddr];
          }
          if (functionName === 'getThreshold') return 1n;
          if (functionName === 'nonce') return 0n;
          if (functionName === 'VERSION') return '1.4.1';
          if (functionName === 'getModulesPaginated') return [[], '0x0000000000000000000000000000000000000001'];
          if (functionName === 'latestRoundData') return [0n, 3000_00000000n, 0n, 0n, 0n];
          return 0n;
        },
        getStorageAt: async () => '0x0',
        getBalance: async () => {
          if (reads === 1) throw new Error('balance RPC timeout');
          return 0n;
        },
      });
      await db.query("insert into scans(chain_id, address, report) values (1, $1, '{}')", [safeAddr]);
      const scan = async () => (await fetch(`${baseUrl}/api/scan?safe=${safeAddr}&chainId=1`)).json();
      assert.deepEqual((await scan()).unavailable, ['ETH balance']);
      assert.deepEqual((await scan()).unavailable, []);
      assert.equal((await scan()).funds.usd, 0);
      assert.equal(reads, 2, 'only the complete report was served from cache');
    } finally {
      if (server) await new Promise<void>((resolve) => server!.close(() => resolve()));
      await db.end();
      execFileSync('dropdb', [...pgCliArgs, '--force', dbName]);
    }
  },
);

test('failed alerts retry after a worker restart without re-evaluating or duplicating a delivered decision',
  { skip: !pgReady && !process.env.CI }, async () => {
    const name = `cosigner_alerts_${process.pid}_${Date.now()}`;
    execFileSync('createdb', [...pgCliArgs, name]);
    const db = connect(pgUrlFor(name));
    const realFetch = globalThis.fetch;
    try {
      await migrate(db);
      const address = owners[0]!.address.toLowerCase() as Address;
      const policy = defaultPolicy(1, address);
      const { rows } = await db.query<SafeRow>(
        `insert into safes (chain_id, address, policy, policy_hash, cosigner, owners, guard, template_sha, webhook_url)
         values (1, $1, $2, $3, $1, $4, $5, $6, $7) returning *`,
        [address, policy, policyHash(policy), [address], PROD_GUARD, currentRelease(), 'https://hooks.slack.com/services/local/test/fixture'],
      );
      const safe = rows[0]!;
      const tx: SafeTx = { to: zeroAddress, value: 1n, data: '0x', operation: 0, safeTxGas: 0n,
        baseGas: 0n, gasPrice: 0n, gasToken: zeroAddress, refundReceiver: zeroAddress, nonce: 0n };
      const hash = safeTxHash(1, address, tx);
      let attempts = 0;
      let evaluations = 0;
      globalThis.fetch = async () => new Response('', { status: ++attempts === 1 ? 503 : 200 });
      const worker = () => new Worker(db, {
        pending: async () => [{ tx: txToJson(tx), safeTxHash: hash, confirmations: [], submissionDate: new Date() }],
        priorPayment: async () => null,
      } as any, {
        run: async () => {
          evaluations++;
          return { safeTxHash: hash, verdict: { decision: 'hold', reasons: [{ level: 'hold', message: 'new recipient' }] } };
        },
      } as any, {
        safeState: async () => ({ nonce: 0, threshold: 1, owners: [address], guard: null, modules: [] }),
        windowStartNonce: async () => 0,
      } as any, { publicOrigin: 'http://localhost', rpc: {}, recheckSeconds: 900 });
      const status = async () => (await db.query('select notified, alert_failed from transactions')).rows[0];
      await worker().pollSafe(safe);
      assert.deepEqual(await status(), { notified: null, alert_failed: true });
      await worker().pollSafe(safe);
      assert.equal(attempts, 1, 'retry respects the delay');
      await db.query("update transactions set alert_due_at = now() - interval '1 second'");
      await Promise.all([worker().pollSafe(safe), worker().pollSafe(safe)]);
      assert.deepEqual(await status(), { notified: 'hold', alert_failed: false });
      await db.query("update transactions set evaluated_at = now() - interval '1 hour'");
      await worker().pollSafe(safe);
      assert.equal(evaluations, 2);
      assert.equal(attempts, 2);
    } finally {
      globalThis.fetch = realFetch;
      await db.end();
      execFileSync('dropdb', [...pgCliArgs, '--force', name]);
    }
  },
);
