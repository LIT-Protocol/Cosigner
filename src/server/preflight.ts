// Pre-flight safety verification before handing an owner a Safe Transaction Builder file.
// Verifies Safe proxy bytecode, singleton & version compatibility, deployed guard & SignatureGate
// bytecode, plan invariants, co-signer evaluation readiness (both RPCs, price feeds, history, key),
// and runs PreflightHelper via eth_call state overrides against the live Safe to prove that
// installation succeeds, hash calculation matches, callbacks keep working, and the co-signer-free
// scheduleDisable() exit succeeds.
import {
  decodeFunctionData,
  decodeFunctionResult,
  encodeAbiParameters,
  encodeFunctionData,
  keccak256,
  pad,
  parseAbi,
  zeroAddress,
  type PublicClient,
} from 'viem';
import type { ActionParams } from '../action/main.js';
import type { Runner } from '../action/runner.js';
import type { RpcKeys } from '../facts/rpc.js';
import { COSIGNER_GUARD_DEPLOYED_BYTECODE, PREFLIGHT_HELPER_ABI, PREFLIGHT_HELPER_CODE } from '../generated/preflight.js';
import { policyHash } from '../policy/canonical.js';
import type { Address, Hex, Policy, SafeTxJson } from '../policy/types.js';
import { signatureState, STOCK_HANDLERS } from './gates.js';
import {
  guardAbi,
  isLegacyGuard,
  knownGuard,
  safeAbi,
  SUPPORTED_PROXY_CODEHASHES,
  SUPPORTED_SINGLETONS,
  supportedSafeVersion,
  type GuardState,
  type SafeState,
} from './onchain.js';
import { DEFAULT_MULTISEND_CALL_ONLY, packPlanBatch, type PlanStep } from './plans.js';
import { sanitizeError } from './sanitize.js';

export type PreflightOutcome =
  | { status: 'passed' }
  | { status: 'skipped'; reason: string }
  | { status: 'unavailable'; reason: string }
  | { status: 'failed'; reason: string };

/** Raised when an RPC transport/state-override call cannot execute (as opposed to a negative on-chain result). */
export class PreflightTransportError extends Error {}

/** Scratch address where PreflightHelper is injected for eth_call only. */
export const PREFLIGHT_ADDRESS = '0x00000000000000000000000000000000c0519aef' as Address;
const GUARD_INTERFACE_ID = '0xe6d7a83a' as Hex;
const MIN_EXIT_DELAY = 86400;
const MAX_EXIT_DELAY = 30 * 86400;

const gateViewAbi = parseAbi([
  'function GUARD() view returns (address)',
  'function INNER() view returns (address)',
]);

const ENABLE_ALLOWED_SELECTORS = new Set([
  '0xf08a0323', // safe.setFallbackHandler(address)
  '0xe19a9dd9', // safe.setGuard(address)
  '0x8bca14db', // guard.setup(address,bytes32,uint32)
  '0x02045138', // guard.setCosigner(address)
  '0x97238b75', // guard.setPolicyHash(bytes32)
  '0x9bc58fb3', // guard.cancelDisable()
  '0x2f2770db', // guard.disable()
]);

const REMOVE_ALLOWED_SELECTORS = new Set([
  '0xe19a9dd9', // safe.setGuard(address)
  '0x2f2770db', // guard.disable()
  '0xf08a0323', // safe.setFallbackHandler(address)
]);

export interface SafeCompatibility {
  ok: boolean;
  blockers: string[];
  warnings: string[];
  otherGuard: Address | null;
  legacyGuardInstalled: boolean;
  installedGuardLabel: string | null;
  unsupportedSingleton: boolean;
  unsupportedProxy: boolean;
  unsupportedVersion: boolean;
  singletonLabel: string | null;
  proxyLabel: string | null;
  contractOwners: Address[];
  unknownOwnerCodes: Address[];
  requiresContractOwner: boolean;
}

/**
 * Pure compatibility check for whether a Safe can safely install `targetGuard`.
 * Fails closed on missing version, zero/unrecognised singleton, or unrecognised proxy bytecode.
 */
export function assessSafeCompatibility(
  state: {
    version?: string | null;
    singleton?: Address | null;
    proxyCodeHash?: Hex | null;
    owners?: Address[];
    contractOwners?: Address[];
    unknownOwnerCodes?: Address[];
    threshold?: number | null;
    guard: GuardState | null;
  },
  targetGuard: Address | null,
  expectedCosigner?: Address | null,
  nowSec = Date.now() / 1000,
): SafeCompatibility {
  const blockers: string[] = [];
  const warnings: string[] = [];
  const version = state.version ?? null;
  const singleton = state.singleton?.toLowerCase() ?? null;
  const singletonMeta = singleton && singleton !== zeroAddress ? (SUPPORTED_SINGLETONS[singleton] ?? null) : null;
  const singletonLabel = singletonMeta?.label ?? null;
  const proxyHash = state.proxyCodeHash?.toLowerCase() ?? null;
  const proxyLabel = proxyHash ? (SUPPORTED_PROXY_CODEHASHES[proxyHash] ?? null) : null;

  const unsupportedVersion = !version || !supportedSafeVersion(version);
  if (unsupportedVersion) {
    blockers.push(
      version
        ? `Safe version ${version} is not supported for enforcement (requires Safe 1.3.0 to 1.5.x).`
        : 'Could not read a supported Safe version (requires Safe 1.3.0 to 1.5.x).',
    );
  }

  const unsupportedSingleton = !singletonMeta;
  if (unsupportedSingleton) {
    blockers.push(
      singleton && singleton !== zeroAddress
        ? `This Safe uses an unrecognised singleton (${singleton}). Enforcement is limited to official Safe 1.3.0, 1.4.1 and 1.5.0 contracts.`
        : 'This contract does not store an official Safe singleton in slot 0 (for example, an EIP-1167 clone or non-proxy contract). Enforcement requires an official SafeProxy.',
    );
  } else if (version && !version.startsWith(singletonMeta.versionPrefix)) {
    blockers.push(`Safe version (${version}) does not match its singleton (${singletonMeta.label}).`);
  }

  const unsupportedProxy = proxyHash !== null && !proxyLabel;
  if (unsupportedProxy) {
    blockers.push(
      'This Safe does not use an official SafeProxy runtime bytecode (1.0.0–1.5.0). Enforcement is limited to official SafeProxy contracts.',
    );
  }

  const installed = state.guard?.installed?.toLowerCase() ?? zeroAddress;
  const installedKnown = knownGuard(installed);
  const installedGuardLabel = installedKnown?.label ?? null;
  const otherGuard =
    targetGuard && installed !== zeroAddress && installed !== targetGuard.toLowerCase() ? (installed as Address) : null;
  const legacyGuardInstalled = isLegacyGuard(otherGuard);
  if (legacyGuardInstalled) {
    blockers.push(
      `This Safe still has an earlier Cosigner guard (${installedGuardLabel ?? otherGuard}) installed. Exit and remove that guard before enabling the current one.`,
    );
  } else if (otherGuard) {
    blockers.push(`Another transaction guard (${otherGuard}) is already installed on this Safe. Remove it before enabling Lit Cosigner.`);
  }

  if (
    targetGuard &&
    expectedCosigner &&
    state.guard &&
    installed === targetGuard.toLowerCase() &&
    state.guard.cosigner.toLowerCase() !== zeroAddress &&
    state.guard.cosigner.toLowerCase() !== expectedCosigner.toLowerCase() &&
    (state.guard.disableAt === 0 || nowSec < state.guard.disableAt)
  ) {
    blockers.push(`The guard is already enforcing with a different co-signer (${state.guard.cosigner}). Exit that co-signer first.`);
  }

  const contractOwners = state.contractOwners ?? [];
  const unknownOwnerCodes = state.unknownOwnerCodes ?? [];
  const totalOwners = state.owners?.length ?? 0;
  const threshold = state.threshold ?? 0;
  const confirmedEoaOwners = Math.max(0, totalOwners - contractOwners.length - unknownOwnerCodes.length);
  const requiresContractOwner = contractOwners.length > 0 && threshold > totalOwners - contractOwners.length;
  if (requiresContractOwner) {
    warnings.push(
      `This Safe requires at least one smart-contract owner to meet its ${threshold}-of-${totalOwners} threshold. Automated pre-flight uses a synthetic owner override and cannot test custom contract-owner signing; make sure your contract owner(s) can sign or call approveHash for scheduleDisable() if you ever need to exit.`,
    );
  } else if (contractOwners.length > 0) {
    warnings.push(
      `${contractOwners.length} owner${contractOwners.length === 1 ? ' is a smart contract' : 's are smart contracts'}. If an owner is another Safe behind Cosigner's SignatureGate, it must use on-chain approveHash (or exit first) rather than EIP-1271.`,
    );
  }
  if (unknownOwnerCodes.length > 0 && threshold > confirmedEoaOwners) {
    warnings.push(
      `Could not verify on-chain bytecode for ${unknownOwnerCodes.length} owner address${unknownOwnerCodes.length === 1 ? '' : 'es'}. If any of them is a smart contract required to meet your ${threshold}-of-${totalOwners} threshold, verify it can sign or call approveHash for scheduleDisable().`,
    );
  }

  return {
    ok: blockers.length === 0,
    blockers,
    warnings,
    otherGuard,
    legacyGuardInstalled,
    installedGuardLabel,
    unsupportedSingleton,
    unsupportedProxy,
    unsupportedVersion,
    singletonLabel,
    proxyLabel,
    contractOwners,
    unknownOwnerCodes,
    requiresContractOwner,
  };
}

function preflightOverrides(safe: Address) {
  const one = pad('0x1');
  const ownerSlot = keccak256(encodeAbiParameters([{ type: 'address' }, { type: 'uint256' }], [PREFLIGHT_ADDRESS, 2n]));
  return {
    [PREFLIGHT_ADDRESS]: { code: `0x${PREFLIGHT_HELPER_CODE.replace(/^0x/, '')}` },
    [safe.toLowerCase()]: {
      stateDiff: {
        [pad('0x4')]: one, // threshold = 1
        [ownerSlot]: one, // PREFLIGHT_ADDRESS is an owner
      },
    },
  };
}

async function callPreflight(client: PublicClient, safe: Address, data: Hex): Promise<{ ok: boolean; reason: string }> {
  const raw = (await client.request({
    method: 'eth_call',
    params: [{ to: PREFLIGHT_ADDRESS, data }, 'latest', preflightOverrides(safe)] as any,
  })) as Hex;
  const decoded = decodeFunctionResult({
    abi: PREFLIGHT_HELPER_ABI,
    functionName: 'verifyEnable',
    data: raw,
  }) as readonly [boolean, string];
  return { ok: decoded[0], reason: decoded[1] };
}

export interface PreflightEnableOptions {
  safe: Address;
  guard: Address;
  state: SafeState;
  cosigner: Address;
  policy: Policy;
  policyHash: Hex;
  exitDelayDays: number;
  steps: PlanStep[];
  multiSendCallOnly?: Address;
  /** For local Anvil tests deploying fresh Safe singletons not at canonical mainnet addresses. */
  allowCustomSingleton?: boolean;
  /** For local Anvil tests deploying SafeProxy compiled locally instead of canonical factory bytecode. */
  allowCustomProxy?: boolean;
  /** Skip exact deployed bytecode comparison (still requires code, ERC-165, and bounded exit delay). */
  allowCustomGuardBytecode?: boolean;
}

/**
 * Verifies every static and live on-chain safety invariant before handing out an `enable` plan.
 * Throws a controlled, sanitized Error if anything is unsafe, misconfigured, or fails dry-run simulation.
 */
export async function preflightEnable(client: PublicClient, opts: PreflightEnableOptions): Promise<void> {
  const safe = opts.safe.toLowerCase() as Address;
  const guard = opts.guard.toLowerCase() as Address;
  const cosigner = opts.cosigner.toLowerCase() as Address;
  const expectedHash = opts.policyHash.toLowerCase() as Hex;

  if (!/^0x[0-9a-f]{40}$/.test(cosigner) || cosigner === zeroAddress) {
    throw new Error('Refusing enable plan: invalid co-signer address.');
  }
  if (!Number.isInteger(opts.exitDelayDays) || opts.exitDelayDays < 1 || opts.exitDelayDays > 30) {
    throw new Error('Refusing enable plan: exit delay must be between 1 and 30 days.');
  }
  if (policyHash(opts.policy).toLowerCase() !== expectedHash) {
    throw new Error('Refusing enable plan: stored policy does not match its policy hash.');
  }

  // 1. Safe proxy bytecode, version, singleton, and existing guard checks.
  const compat = assessSafeCompatibility(opts.state, guard, cosigner, opts.state.blockTimestamp);
  const blockers = compat.blockers.filter((b) => {
    if (opts.allowCustomSingleton && (b.includes('unrecognised singleton') || b.includes('slot 0'))) return false;
    if (opts.allowCustomProxy && b.includes('SafeProxy runtime bytecode')) return false;
    return true;
  });
  if (blockers.length) throw new Error(blockers[0]!);

  if (!opts.allowCustomProxy && !opts.state.proxyCodeHash) {
    throw new Error('Refusing enable plan: could not verify SafeProxy runtime bytecode on-chain.');
  }

  // 2. Verify target CosignerGuard on-chain (prevents Safe 1.3.0 permanent brick from bad guard address).
  let guardCode: Hex | undefined;
  try {
    guardCode = await client.getCode({ address: guard });
  } catch (e) {
    console.error('preflightEnable getCode(guard) failed:', sanitizeError(e));
    throw new Error('Could not verify the guard contract on-chain. Try again shortly.');
  }
  if (!guardCode || guardCode === '0x') {
    throw new Error(`Refusing enable plan: guard contract ${guard} has no deployed code on this chain.`);
  }
  if (!opts.allowCustomGuardBytecode && guardCode.toLowerCase() !== COSIGNER_GUARD_DEPLOYED_BYTECODE.toLowerCase()) {
    throw new Error(`Refusing enable plan: contract at ${guard} does not match verified CosignerGuard bytecode.`);
  }
  const [supportsGuard, minDelay, maxDelay] = await Promise.all([
    client.readContract({ address: guard, abi: guardAbi, functionName: 'supportsInterface', args: [GUARD_INTERFACE_ID] }).catch(() => false),
    client.readContract({ address: guard, abi: guardAbi, functionName: 'MIN_EXIT_DELAY' }).catch(() => 0),
    client.readContract({ address: guard, abi: guardAbi, functionName: 'MAX_EXIT_DELAY' }).catch(() => 0),
  ]);
  if (!supportsGuard || Number(minDelay) !== MIN_EXIT_DELAY || Number(maxDelay) !== MAX_EXIT_DELAY) {
    throw new Error(`Refusing enable plan: guard contract ${guard} failed interface and exit-delay verification.`);
  }

  // 3. Verify plan steps only touch safe/guard with whitelisted selectors, and verify any SignatureGate on-chain.
  let expectedFallbackHandler: Address = zeroAddress;
  for (const step of opts.steps) {
    const to = step.to.toLowerCase();
    const sel = step.data.slice(0, 10).toLowerCase();
    if (to !== safe && to !== guard) {
      throw new Error(`Refusing enable plan: unexpected target ${step.to}.`);
    }
    if (!ENABLE_ALLOWED_SELECTORS.has(sel)) {
      throw new Error(`Refusing enable plan: unexpected function selector ${sel}.`);
    }
    if (to === safe && sel === '0xf08a0323') {
      const { args } = decodeFunctionData({ abi: safeAbi, data: step.data });
      const gate = (args[0] as Address).toLowerCase() as Address;
      const sigState = signatureState(guard, opts.state.fallbackHandler);
      if (sigState.kind !== 'open' || sigState.gate !== gate) {
        throw new Error(`Refusing enable plan: fallback handler ${gate} does not match expected SignatureGate.`);
      }
      let gateCode: Hex | undefined;
      try {
        gateCode = await client.getCode({ address: gate });
      } catch (e) {
        console.error('preflightEnable getCode(gate) failed:', sanitizeError(e));
        throw new Error('Could not verify SignatureGate on-chain. Try again shortly.');
      }
      if (!gateCode || gateCode === '0x') {
        throw new Error(`Refusing enable plan: SignatureGate ${gate} is not deployed on this chain.`);
      }
      const [gateGuard, gateInner] = await Promise.all([
        client.readContract({ address: gate, abi: gateViewAbi, functionName: 'GUARD' }),
        client.readContract({ address: gate, abi: gateViewAbi, functionName: 'INNER' }),
      ]);
      if (
        gateGuard.toLowerCase() !== guard ||
        !STOCK_HANDLERS.includes(gateInner.toLowerCase() as Address) ||
        gateInner.toLowerCase() !== opts.state.fallbackHandler.toLowerCase()
      ) {
        throw new Error(`Refusing enable plan: SignatureGate ${gate} does not match this Safe's handler and guard.`);
      }
      expectedFallbackHandler = gate;
    }
  }

  // 4. Live eth_call dry-run on this Safe: install -> verify config & callbacks -> verify NotApproved(hash) -> verify scheduleDisable() succeeds!
  const multiSend = opts.multiSendCallOnly ?? DEFAULT_MULTISEND_CALL_ONLY;
  const batch = packPlanBatch(opts.steps, multiSend);
  if (batch.operation === 1) {
    let msCode: Hex | undefined;
    try {
      msCode = await client.getCode({ address: batch.to });
    } catch (e) {
      console.error('preflightEnable getCode(multiSend) failed:', sanitizeError(e));
      throw new Error('Could not verify MultiSendCallOnly on-chain. Try again shortly.');
    }
    if (!msCode || msCode === '0x') {
      throw new Error(`Refusing enable plan: MultiSendCallOnly ${batch.to} is not deployed on this chain.`);
    }
  }

  const checkData = encodeFunctionData({
    abi: PREFLIGHT_HELPER_ABI,
    functionName: 'verifyEnable',
    args: [
      {
        safe,
        guard,
        expectedCosigner: cosigner,
        expectedPolicyHash: expectedHash,
        expectedExitDelay: opts.exitDelayDays * 86400,
        expectedFallbackHandler,
        installTo: batch.to,
        installData: batch.data,
        installOperation: batch.operation,
      },
    ],
  });
  let result: { ok: boolean; reason: string };
  try {
    result = await callPreflight(client, safe, checkData);
  } catch (e) {
    console.error('preflightEnable eth_call failed:', sanitizeError(e));
    throw new Error('Pre-flight simulation could not complete on-chain. Try again shortly.');
  }
  if (!result.ok) {
    throw new Error(`Pre-flight safety check failed on this Safe: ${result.reason}`);
  }
}

export interface PreflightCosignerOptions {
  chainId: number;
  safe: Address;
  guard: Address;
  release: string;
  expectedCosigner: Address;
  policy: Policy;
  policyHash: Hex;
  nonce: number;
  history: NonNullable<ActionParams['history']>;
  rpc: RpcKeys;
  /**
   * Ignore the expected `rule: 'policy'` mismatch when testing a candidate pending policy against
   * a Safe that already has a different policy hash registered on-chain. Every other refusal or
   * hold (price feeds, >40 txs in outflow window, RPC quorum, simulation) still fails preflight.
   */
  ignorePolicyMismatch?: boolean;
}

const POLICY_MISMATCH_MSG = 'The policy supplied is not the one this Safe registered on-chain.';

/**
 * Proves that the Safe's actual enrolled co-signer action can evaluate a harmless zero-value
 * transaction right now (both RPC providers configured and agreeing, price feeds fresh, recent
 * history verifiable within the 40-tx limit, pinned release loadable, derived co-signer key matches).
 * Prevents enabling enforcement or registering a policy change that would refuse every transaction.
 */
export async function preflightCosigner(runner: Runner, opts: PreflightCosignerOptions): Promise<void> {
  const probeTx: SafeTxJson = {
    to: opts.safe.toLowerCase() as Address,
    value: '0',
    data: '0x',
    operation: 0,
    safeTxGas: '0',
    baseGas: '0',
    gasPrice: '0',
    gasToken: zeroAddress,
    refundReceiver: zeroAddress,
    nonce: String(opts.nonce),
  };
  let result;
  try {
    result = await runner.run(
      { chainId: opts.chainId, safe: opts.safe, guard: opts.guard, release: opts.release },
      { tx: probeTx, policy: opts.policy, history: opts.history, priorPayments: [], firstSeen: null, rpc: opts.rpc },
    );
  } catch (e) {
    const clean = sanitizeError(e);
    console.error('preflightCosigner failed:', clean);
    throw new Error(`Co-signer readiness check failed: ${clean}`);
  }
  if (result.cosigner.toLowerCase() !== opts.expectedCosigner.toLowerCase()) {
    throw new Error('Co-signer readiness check failed: derived co-signer key does not match this Safe.');
  }
  if (result.policyHash.toLowerCase() !== opts.policyHash.toLowerCase()) {
    throw new Error('Co-signer readiness check failed: evaluated policy hash does not match.');
  }
  const blocking = result.verdict.reasons.filter((r) => {
    if (r.level !== 'refuse' && r.level !== 'hold') return false;
    if (opts.ignorePolicyMismatch && r.rule === 'policy' && r.message === POLICY_MISMATCH_MSG) return false;
    return true;
  });
  const ok = opts.ignorePolicyMismatch ? blocking.length === 0 : result.verdict.decision === 'sign' && blocking.length === 0;
  if (!ok) {
    const why = blocking.map((r) => r.message).join(' ');
    throw new Error(
      `Co-signer cannot currently approve transactions with this policy (${why || result.verdict.decision}). Resolve this before continuing.`,
    );
  }
}

/** Verifies via live eth_call that scheduleDisable() will succeed on this Safe without co-signer approval. */
export async function preflightExit(client: PublicClient, safe: Address, guard: Address): Promise<void> {
  const data = encodeFunctionData({
    abi: PREFLIGHT_HELPER_ABI,
    functionName: 'verifyExit',
    args: [safe, guard],
  });
  let result: { ok: boolean; reason: string };
  try {
    result = await callPreflight(client, safe, data);
  } catch (e) {
    console.error('preflightExit eth_call failed:', sanitizeError(e));
    throw new PreflightTransportError('Pre-flight exit check could not complete on-chain. Try again shortly.');
  }
  if (!result.ok) {
    throw new Error(`Pre-flight exit check failed: ${result.reason}`);
  }
}

/** Verifies via live eth_call that the post-exit remove batch clears the guard and restores any fallback handler. */
export async function preflightRemove(
  client: PublicClient,
  safe: Address,
  guard: Address,
  steps: PlanStep[],
  expectedFallbackHandler: Address = zeroAddress,
  multiSendCallOnly: Address = DEFAULT_MULTISEND_CALL_ONLY,
): Promise<void> {
  for (const step of steps) {
    const to = step.to.toLowerCase();
    const sel = step.data.slice(0, 10).toLowerCase();
    if (to !== safe.toLowerCase() && to !== guard.toLowerCase()) {
      throw new Error(`Refusing remove plan: unexpected target ${step.to}.`);
    }
    if (!REMOVE_ALLOWED_SELECTORS.has(sel)) {
      throw new Error(`Refusing remove plan: unexpected selector ${sel}.`);
    }
  }
  const batch = packPlanBatch(steps, multiSendCallOnly);
  const data = encodeFunctionData({
    abi: PREFLIGHT_HELPER_ABI,
    functionName: 'verifyRemove',
    args: [safe, guard, batch.to, batch.data, batch.operation, expectedFallbackHandler],
  });
  let result: { ok: boolean; reason: string };
  try {
    result = await callPreflight(client, safe, data);
  } catch (e) {
    console.error('preflightRemove eth_call failed:', sanitizeError(e));
    throw new PreflightTransportError('Pre-flight remove check could not complete on-chain. Try again shortly.');
  }
  if (!result.ok) {
    throw new Error(`Pre-flight remove check failed: ${result.reason}`);
  }
}
