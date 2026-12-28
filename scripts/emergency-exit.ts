// Standalone emergency exit tool. Depends ONLY on an Ethereum/Base/Arbitrum RPC — never on the
// Cosigner server, Postgres, Lit enclave, or Safe Transaction Service.
//
// Usage:
//   npm run emergency-exit -- <chainId> <safeAddress> [--out <dir>] [--rpc <url>]
//
// Recognizes ALL four shipped CosignerGuard deployments (v1–v4) and their SignatureGates, verifies
// the RPC chain ID, reads the Safe's on-chain nonce and guard state at a single pinned block, runs
// eth_call preflight where supported, and ALWAYS emits recovery files and raw calldata (even if
// preflight is unavailable or fails) unless an unrelated third-party guard is installed.
import { mkdirSync, realpathSync, writeFileSync } from 'node:fs';
import { join, resolve } from 'node:path';
import { pathToFileURL } from 'node:url';
import { createPublicClient, encodeFunctionData, getAddress, http, zeroAddress } from 'viem';
import { chain } from '../src/chains.js';
import { GUARD_SLOT } from '../src/facts/collect.js';
import type { Address, Hex } from '../src/policy/types.js';
import { findBlockedGate } from '../src/server/gates.js';
import {
  FALLBACK_SLOT,
  guardAbi,
  guardHasDisable,
  isKnownGuard,
  isLegacyGuard,
  knownGuard,
  safeAbi,
  SINGLETON_SLOT,
  slotAddr,
} from '../src/server/onchain.js';
import { builderChecksum } from '../src/server/plans.js';
import {
  preflightExit,
  preflightRemove,
  PreflightTransportError,
  type PreflightOutcome,
} from '../src/server/preflight.js';
import { sanitizeError } from '../src/server/sanitize.js';

export type { PreflightOutcome };

const PUBLIC_RPCS: Record<number, string> = {
  1: 'https://ethereum-rpc.publicnode.com',
  8453: 'https://mainnet.base.org',
  42161: 'https://arb1.arbitrum.io/rpc',
};

export interface EmergencyPlanOutput {
  chainId: number;
  safe: Address;
  nonce: number;
  installedGuard: Address;
  installedGuardLabel: string | null;
  isCosignerGuard: boolean;
  isLegacyGuard: boolean;
  unrelatedGuard: Address | null;
  enforcing: boolean;
  blockTimestamp: number;
  disableAt: number;
  exitDelay: number;
  restoreHandler: Address | null;
  exitPreflight: PreflightOutcome;
  removePreflight: PreflightOutcome;
  exitBatch: ReturnType<typeof makeBuilderFile> | null;
  removeBatch: ReturnType<typeof makeBuilderFile> | null;
}

function makeBuilderFile(chainId: number, safe: Address, name: string, steps: { to: Address; data: Hex }[]) {
  const file = {
    version: '1.0',
    chainId: String(chainId),
    createdAt: Date.now(),
    meta: { name, description: '', txBuilderVersion: '1.17.0', createdFromSafeAddress: getAddress(safe) },
    transactions: steps.map((s) => ({
      to: getAddress(s.to),
      value: '0',
      data: s.data,
      contractMethod: null,
      contractInputsValues: null,
    })),
  };
  return { ...file, meta: { ...file.meta, checksum: builderChecksum(file) } };
}

export async function buildEmergencyExit(
  chainId: number,
  safeRaw: string,
  rpcUrl: string,
  opts: { verifyPreflight?: boolean } = {},
): Promise<EmergencyPlanOutput> {
  if (!/^0x[0-9a-fA-F]{40}$/.test(safeRaw)) throw new Error(`invalid Safe address: ${safeRaw}`);
  const safe = safeRaw.toLowerCase() as Address;
  const c = chain(chainId);
  const client = createPublicClient({ transport: http(rpcUrl) });

  const rpcChainId = await client.getChainId();
  if (rpcChainId !== chainId) {
    throw new Error(`RPC chain ID mismatch: expected ${chainId} (${c.name}), got ${rpcChainId}`);
  }

  const block = await client.getBlock({ blockTag: 'latest' });
  const blockNumber = block.number;
  const blockTimestamp = Number(block.timestamp);

  const [nonceRaw, guardWord, fallbackWord, singletonWord] = await Promise.all([
    client.readContract({ address: safe, abi: safeAbi, functionName: 'nonce', blockNumber }),
    client.getStorageAt({ address: safe, slot: GUARD_SLOT as Hex, blockNumber }),
    client.getStorageAt({ address: safe, slot: FALLBACK_SLOT, blockNumber }),
    client.getStorageAt({ address: safe, slot: SINGLETON_SLOT, blockNumber }),
  ]);

  const nonce = Number(nonceRaw);
  const installedGuard = slotAddr(guardWord);
  const fallbackHandler = slotAddr(fallbackWord);
  const singleton = slotAddr(singletonWord);
  if (singleton === zeroAddress) throw new Error(`No Safe proxy found at ${safe} on ${c.name}`);

  const isCurrent = !!c.guard && installedGuard === c.guard.toLowerCase();
  const isLegacy = isLegacyGuard(installedGuard);
  const isCosignerGuard = isCurrent || isKnownGuard(installedGuard);
  const installedGuardLabel = knownGuard(installedGuard)?.label ?? (isCurrent ? 'CosignerGuard (configured)' : null);
  const unrelatedGuard = installedGuard !== zeroAddress && !isCosignerGuard ? installedGuard : null;

  let enforcing = false;
  let disableAt = 0;
  let exitDelay = 0;
  let configured = false;
  if (isCosignerGuard) {
    const cfg = await client.readContract({
      address: installedGuard,
      abi: guardAbi,
      functionName: 'config',
      args: [safe],
      blockNumber,
    });
    configured = cfg.cosigner.toLowerCase() !== zeroAddress;
    exitDelay = Number(cfg.exitDelay);
    disableAt = Number(cfg.disableAt);
    enforcing = configured && (disableAt === 0 || blockTimestamp < disableAt);
  }

  // Inspect SignatureGate across the installed guard AND all known shipped CosignerGuard versions.
  const blockedGate = findBlockedGate(fallbackHandler, isCosignerGuard ? installedGuard : c.guard);
  const restoreHandler = blockedGate ? blockedGate.restore : null;

  const exitSteps: { to: Address; data: Hex }[] = isCosignerGuard
    ? [{ to: installedGuard, data: encodeFunctionData({ abi: guardAbi, functionName: 'scheduleDisable' }) }]
    : [];

  // Never generate setGuard(0) for an unrelated third-party guard!
  const removeSteps: { to: Address; data: Hex }[] = [];
  if (isCosignerGuard) {
    removeSteps.push({ to: safe, data: encodeFunctionData({ abi: safeAbi, functionName: 'setGuard', args: [zeroAddress] }) });
    // Only v4 (and custom test guards) implement disable(); v1/v2/v3 do not.
    if (guardHasDisable(installedGuard) && configured) {
      removeSteps.push({ to: installedGuard, data: encodeFunctionData({ abi: guardAbi, functionName: 'disable' }) });
    }
  }
  if (restoreHandler) {
    removeSteps.push({ to: safe, data: encodeFunctionData({ abi: safeAbi, functionName: 'setFallbackHandler', args: [restoreHandler] }) });
  }

  let exitPreflight: PreflightOutcome = { status: 'skipped', reason: 'not applicable' };
  let removePreflight: PreflightOutcome = { status: 'skipped', reason: 'not applicable' };

  if (opts.verifyPreflight === false) {
    exitPreflight = { status: 'skipped', reason: 'disabled by caller' };
    removePreflight = { status: 'skipped', reason: 'disabled by caller' };
  } else if (isCosignerGuard) {
    if (enforcing && disableAt === 0) {
      try {
        await preflightExit(client, safe, installedGuard);
        exitPreflight = { status: 'passed' };
      } catch (e) {
        const reason = sanitizeError(e, 300, [rpcUrl]);
        exitPreflight =
          e instanceof PreflightTransportError
            ? { status: 'unavailable', reason: 'RPC did not support eth_call state overrides' }
            : { status: 'failed', reason };
      }
      removePreflight = { status: 'skipped', reason: 'exit delay has not started/elapsed yet' };
    } else if (enforcing && disableAt > 0) {
      exitPreflight = { status: 'skipped', reason: 'exit is already scheduled' };
      removePreflight = { status: 'skipped', reason: 'exit delay has not elapsed yet' };
    } else if (!enforcing && removeSteps.length > 0) {
      exitPreflight = { status: 'skipped', reason: 'guard is no longer enforcing' };
      try {
        await preflightRemove(
          client,
          safe,
          installedGuard,
          removeSteps.map((s) => ({ ...s, what: '' })),
          restoreHandler ?? zeroAddress,
        );
        removePreflight = { status: 'passed' };
      } catch (e) {
        const reason = sanitizeError(e, 300, [rpcUrl]);
        removePreflight =
          e instanceof PreflightTransportError
            ? { status: 'unavailable', reason: 'RPC did not support eth_call state overrides' }
            : { status: 'failed', reason };
      }
    }
  } else if (unrelatedGuard) {
    exitPreflight = { status: 'skipped', reason: 'unrelated guard installed' };
    removePreflight = { status: 'skipped', reason: 'unrelated guard installed' };
  }

  return {
    chainId,
    safe,
    nonce,
    installedGuard,
    installedGuardLabel,
    isCosignerGuard,
    isLegacyGuard: isLegacy,
    unrelatedGuard,
    enforcing,
    blockTimestamp,
    disableAt,
    exitDelay,
    restoreHandler,
    exitPreflight,
    removePreflight,
    exitBatch: exitSteps.length ? makeBuilderFile(chainId, safe, 'Emergency Exit Lit Cosigner', exitSteps) : null,
    removeBatch: removeSteps.length ? makeBuilderFile(chainId, safe, 'Remove Lit Cosigner Guard', removeSteps) : null,
  };
}

const fmtPreflight = (p: PreflightOutcome) =>
  p.status === 'passed'
    ? 'PASSED'
    : p.status === 'failed'
      ? `FAILED (${p.reason}) — recovery files were STILL written; inspect before executing`
      : p.status === 'unavailable'
        ? `UNAVAILABLE (${p.reason})`
        : `SKIPPED (${p.reason})`;

async function cliMain() {
  const args = process.argv.slice(2);
  const flag = (name: string) => {
    const i = args.indexOf(name);
    return i >= 0 ? args[i + 1] : undefined;
  };
  const positional = args.filter((a, i) => !a.startsWith('--') && !args[i - 1]?.startsWith('--'));
  const chainId = Number(positional[0]);
  const safeAddr = positional[1];
  if (!chainId || !safeAddr) {
    console.error('Usage: npm run emergency-exit -- <chainId> <safeAddress> [--out <dir>] [--rpc <url>]');
    process.exit(1);
  }
  const c = chain(chainId);
  const rpcUrl =
    flag('--rpc') ??
    (process.env.ALCHEMY_API_KEY ? `https://${c.alchemyHost}/v2/${process.env.ALCHEMY_API_KEY}` : PUBLIC_RPCS[chainId]);
  if (!rpcUrl) throw new Error(`No RPC URL available for chain ${chainId}`);

  const outDir = flag('--out') ?? 'dist/emergency-exit';
  let result: EmergencyPlanOutput;
  try {
    result = await buildEmergencyExit(chainId, safeAddr, rpcUrl);
  } catch (e) {
    console.error('Emergency exit failed:', sanitizeError(e, 500, [rpcUrl, process.env.ALCHEMY_API_KEY, process.env.INFURA_API_KEY]));
    process.exit(1);
  }

  console.log(`\nChain:            ${c.name} (${chainId})`);
  console.log(`Safe:             ${getAddress(result.safe)}`);
  console.log(`On-chain nonce:   ${result.nonce}`);
  console.log(`Installed guard:  ${result.installedGuard === zeroAddress ? '(none)' : getAddress(result.installedGuard)}`);
  if (result.unrelatedGuard) {
    console.log(`\nWARNING: An unrelated guard (${getAddress(result.unrelatedGuard)}) is installed on this Safe.`);
    console.log('This tool only removes Lit Cosigner guards and will NOT generate a setGuard(0) file for an unrelated guard.');
  }
  if (result.isCosignerGuard) {
    console.log(`Guard type:       ${result.installedGuardLabel ?? (result.isLegacyGuard ? 'Legacy CosignerGuard' : 'Current CosignerGuard')}`);
    console.log(`Enforcing now:    ${result.enforcing}`);
    console.log(`Exit delay:       ${result.exitDelay}s (${(result.exitDelay / 86400).toFixed(2)} days)`);
    if (result.disableAt > 0) {
      const rem = Math.max(0, result.disableAt - result.blockTimestamp);
      console.log(`Unlock timestamp: ${new Date(result.disableAt * 1000).toISOString()} (${rem}s remaining on-chain)`);
    }
  }
  if (result.restoreHandler) {
    console.log(`SignatureGate:    Active (will restore stock handler ${getAddress(result.restoreHandler)})`);
  }
  console.log(`Exit preflight:   ${fmtPreflight(result.exitPreflight)}`);
  console.log(`Remove preflight: ${fmtPreflight(result.removePreflight)}`);

  mkdirSync(outDir, { recursive: true });
  const short = result.safe.slice(0, 10);
  if (result.exitBatch) {
    const exitPath = join(outDir, `1-exit-${chainId}-${short}.json`);
    writeFileSync(exitPath, JSON.stringify(result.exitBatch, null, 2));
    console.log(`\nStep 1 (start exit, NO co-signer needed): ${exitPath}`);
    console.log(`  CRITICAL: Submit as a standalone Call (operation=0, value=0, safeTxGas=0, gasPrice=0).`);
    console.log(`  If a blocked/held tx is queued at nonce ${result.nonce}, edit the nonce in Safe to ${result.nonce} to replace it.`);
    console.log(`  Raw call: to=${result.exitBatch.transactions[0]!.to} value=0 data=${result.exitBatch.transactions[0]!.data}`);
  }
  if (result.removeBatch) {
    const removePath = join(outDir, `2-remove-${chainId}-${short}.json`);
    writeFileSync(removePath, JSON.stringify(result.removeBatch, null, 2));
    console.log(`\nStep 2 (remove guard after exit delay, NO co-signer needed): ${removePath}`);
    console.log(`  WARNING: Once block.timestamp >= disableAt, any previously signed queued tx (including cancelDisable)`);
    console.log(`  becomes executable unless replaced. Execute Step 2 promptly at the live Safe nonce.`);
    for (const tx of result.removeBatch.transactions) {
      console.log(`  Raw call: to=${tx.to} value=0 data=${tx.data}`);
    }
  }
  if (!result.exitBatch && !result.removeBatch) {
    console.log('\nNo Lit Cosigner guard or SignatureGate is installed on this Safe — no recovery transactions needed.');
  }
}

const isDirectRun = (() => {
  const entry = process.argv[1];
  if (!entry) return false;
  try {
    return import.meta.url === pathToFileURL(realpathSync(entry)).href;
  } catch {
    return import.meta.url === pathToFileURL(resolve(entry)).href;
  }
})();

if (isDirectRun) {
  cliMain().catch((e) => {
    console.error('Emergency exit failed:', sanitizeError(e, 500, [process.env.ALCHEMY_API_KEY, process.env.INFURA_API_KEY]));
    process.exit(1);
  });
}
