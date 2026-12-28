// Builds the Safe transactions an owner proposes to turn enforcement on, change the policy or
// leave, in the format Safe{Wallet}'s Transaction Builder imports.
import { concat, encodeFunctionData, encodePacked, getAddress, keccak256, parseAbi, toHex, zeroAddress } from 'viem';
import type { Address, Hex } from '../policy/types.js';
import { findBlockedGate, signatureState } from './gates.js';
import { guardAbi, guardHasDisable, isLegacyGuard, safeAbi, supportedSafeVersion } from './onchain.js';
import type { SafeRow } from './worker.js';

export type PlanKind = 'enable' | 'policy' | 'exit' | 'cancel-exit' | 'remove';

/** MultiSendCallOnly 1.4.1, deployed identically on Ethereum, Base and Arbitrum. */
export const DEFAULT_MULTISEND_CALL_ONLY = '0x9641d764fc13c8b624c04430c7356c1c7c8102e2' as Address;
const multiSendAbi = parseAbi(['function multiSend(bytes transactions)']);

export interface PlanStep {
  to: Address;
  data: Hex;
  what: string;
}

/** Encodes a plan's steps exactly as Safe Transaction Builder executes them (direct Call for 1 step, MultiSendCallOnly DELEGATECALL for >1). */
export function packPlanBatch(
  steps: readonly Pick<PlanStep, 'to' | 'data'>[],
  multiSendCallOnly: Address = DEFAULT_MULTISEND_CALL_ONLY,
): { to: Address; data: Hex; operation: 0 | 1 } {
  if (steps.length === 0) throw new Error('plan has no steps');
  if (steps.length === 1) return { to: steps[0]!.to, data: steps[0]!.data, operation: 0 };
  const packed = concat(
    steps.map((s) =>
      encodePacked(['uint8', 'address', 'uint256', 'uint256', 'bytes'], [0, s.to, 0n, BigInt((s.data.length - 2) / 2), s.data]),
    ),
  );
  return {
    to: multiSendCallOnly,
    data: encodeFunctionData({ abi: multiSendAbi, functionName: 'multiSend', args: [packed] }),
    operation: 1,
  };
}

export function plan(kind: PlanKind, safe: SafeRow, guard: Address, exitDelayDays = 7, nowSec = Date.now() / 1000) {
  if (!Number.isInteger(exitDelayDays) || exitDelayDays < 1 || exitDelayDays > 30) {
    throw new Error('Exit delay must be a whole number between 1 and 30 days.');
  }
  const g = (functionName: any, args: any[] = []) => encodeFunctionData({ abi: guardAbi, functionName, args } as any);
  const setHandler = (handler: Address) =>
    encodeFunctionData({ abi: safeAbi, functionName: 'setFallbackHandler', args: [handler] });
  const signatures = signatureState(guard, safe.info?.fallbackHandler);
  let name: string;
  let steps: PlanStep[];
  switch (kind) {
    case 'enable': {
      if (isLegacyGuard(guard)) throw new Error('Remove the old guard and re-enrol this Safe before enabling enforcement.');
      if (!safe.cosigner || safe.cosigner.toLowerCase() === zeroAddress) throw new Error('Co-signer address is missing.');
      if (safe.info?.version && !supportedSafeVersion(safe.info.version)) {
        throw new Error(`Safe version ${safe.info.version} does not support transaction guards (requires Safe 1.3.0 or later).`);
      }
      name = 'Turn on Lit Cosigner';
      const gs = safe.guard_state;
      if (gs && gs.installed.toLowerCase() !== zeroAddress && gs.installed.toLowerCase() !== guard.toLowerCase()) {
        throw new Error(`Another guard (${gs.installed}) is already installed on this Safe. Remove it before enabling Lit Cosigner.`);
      }
      const exited = !!gs && gs.disableAt > 0 && nowSec >= gs.disableAt;
      const alreadyEnforcing = !!gs && gs.cosigner.toLowerCase() !== zeroAddress && !exited;
      if (alreadyEnforcing && gs.installed.toLowerCase() === guard.toLowerCase() && gs.cosigner.toLowerCase() !== safe.cosigner.toLowerCase()) {
        throw new Error(`The guard is already enforcing with a different co-signer (${gs.cosigner}). Exit that co-signer first.`);
      }
      // First, while it still changes nothing: the gate lets signatures through until the guard
      // is enforcing.
      steps =
        signatures.kind === 'open'
          ? [
              {
                to: safe.address,
                data: setHandler(signatures.gate),
                what: 'Stop the Safe signing messages off-chain while enforcement is on. Otherwise its owners could sign a token permit that no guard ever sees.',
              },
            ]
          : [];
      if (alreadyEnforcing && gs.installed.toLowerCase() !== guard.toLowerCase() && gs.exitDelay !== exitDelayDays * 86400) {
        // The guard is configured from an earlier run but not currently installed, so reset it
        // cleanly to apply the newly chosen exit delay.
        steps.push({ to: guard, data: g('disable'), what: 'Clear this Safe’s earlier configuration on the guard.' });
        steps.push({
          to: guard,
          data: g('setup', [safe.cosigner, safe.policy_hash, exitDelayDays * 86400]),
          what: `Register this Safe's co-signer and policy with the guard, with a ${exitDelayDays}-day exit delay.`,
        });
        steps.push({
          to: safe.address,
          data: encodeFunctionData({ abi: safeAbi, functionName: 'setGuard', args: [guard] }),
          what: 'Install the guard. From here every transaction needs the co-signer.',
        });
      } else if (alreadyEnforcing) {
        // The guard is still enforcing for this Safe (e.g. configured earlier or exiting), so update it.
        const before = steps.length;
        if (gs.cosigner.toLowerCase() !== safe.cosigner.toLowerCase()) {
          steps.push({ to: guard, data: g('setCosigner', [safe.cosigner]), what: 'Point the guard at this Safe’s co-signer key.' });
        }
        if (gs.policyHash.toLowerCase() !== safe.policy_hash.toLowerCase()) {
          steps.push({ to: guard, data: g('setPolicyHash', [safe.policy_hash]), what: 'Register this Safe’s policy hash.' });
        }
        if (gs.disableAt > 0) {
          steps.push({ to: guard, data: g('cancelDisable'), what: 'Cancel the pending exit so enforcement continues.' });
        }
        if (gs.installed.toLowerCase() !== guard.toLowerCase()) {
          steps.push({
            to: safe.address,
            data: encodeFunctionData({ abi: safeAbi, functionName: 'setGuard', args: [guard] }),
            what: 'Install the guard. From here every transaction needs the co-signer.',
          });
        }
        if (steps.length === before) throw new Error('enforcement is already on for this Safe');
      } else {
        steps.push({
          to: guard,
          data: g('setup', [safe.cosigner, safe.policy_hash, exitDelayDays * 86400]),
          what: `Register this Safe's co-signer and policy with the guard, with a ${exitDelayDays}-day exit delay.`,
        });
        if (!gs || gs.installed.toLowerCase() !== guard.toLowerCase()) {
          steps.push({
            to: safe.address,
            data: encodeFunctionData({ abi: safeAbi, functionName: 'setGuard', args: [guard] }),
            what: 'Install the guard. From here every transaction needs the co-signer.',
          });
        }
      }
      break;
    }
    case 'policy':
      if (!safe.pending_policy_hash) throw new Error('no policy change is waiting');
      name = 'Change Lit Cosigner policy';
      steps = [{ to: guard, data: g('setPolicyHash', [safe.pending_policy_hash]), what: 'Register the new policy hash.' }];
      break;
    case 'exit':
      name = 'Start leaving Lit Cosigner';
      steps = [{ to: guard, data: g('scheduleDisable'), what: 'Start the exit timer. Needs no co-signer approval.' }];
      break;
    case 'cancel-exit': {
      const gs = safe.guard_state;
      // cancelDisable() on-chain accepts even an expired disableAt and would silently reactivate
      // enforcement; only issue a cancel plan while an exit is actively counting down.
      if (gs && (gs.disableAt === 0 || nowSec >= gs.disableAt)) {
        throw new Error('There is no active exit timer to cancel.');
      }
      name = 'Cancel leaving Lit Cosigner';
      steps = [{ to: guard, data: g('cancelDisable'), what: 'Cancel the exit timer.' }];
      break;
    }
    case 'remove': {
      const gs = safe.guard_state;
      if (gs && gs.installed.toLowerCase() !== zeroAddress && gs.installed.toLowerCase() !== guard.toLowerCase()) {
        throw new Error(`A different guard (${gs.installed}) is installed on this Safe; refusing to generate a removal plan for it.`);
      }
      if (
        gs &&
        gs.installed.toLowerCase() === guard.toLowerCase() &&
        gs.cosigner.toLowerCase() !== zeroAddress &&
        (gs.disableAt === 0 || nowSec < gs.disableAt)
      ) {
        throw new Error('The exit delay has not passed on-chain yet. Wait until it completes before removing the guard.');
      }
      const blockedGate = findBlockedGate(safe.info?.fallbackHandler, guard);
      name = 'Remove Lit Cosigner guard';
      steps = [
        {
          to: safe.address,
          data: encodeFunctionData({ abi: safeAbi, functionName: 'setGuard', args: [zeroAddress] }),
          what: 'Remove the guard from the Safe.',
        },
        ...(guardHasDisable(guard) && safe.guard_state && safe.guard_state.cosigner.toLowerCase() !== zeroAddress
          ? [{ to: guard, data: g('disable'), what: 'Clear this Safe’s configuration on the guard.' }]
          : []),
        ...(blockedGate
          ? [{ to: safe.address, data: setHandler(blockedGate.restore), what: "Put back Safe's own fallback handler." }]
          : []),
      ];
      break;
    }
  }
  const allowedTargets = new Set([safe.address.toLowerCase(), guard.toLowerCase()]);
  for (const s of steps) {
    if (!allowedTargets.has(s.to.toLowerCase())) {
      throw new Error(`Refusing to generate a plan targeting unexpected address ${s.to}`);
    }
  }
  const file = {
    version: '1.0',
    chainId: String(safe.chain_id),
    createdAt: Date.now(),
    meta: { name, description: '', txBuilderVersion: '1.17.0', createdFromSafeAddress: getAddress(safe.address) },
    transactions: steps.map((s) => ({ to: getAddress(s.to), value: '0', data: s.data, contractMethod: null, contractInputsValues: null })),
  };
  return { name, steps, transactionBuilder: { ...file, meta: { ...file.meta, checksum: builderChecksum(file) } } };
}

/** Transaction Builder's own serialisation of a batch file: keys sorted, listed before their values. */
function serialise(value: unknown): string {
  if (Array.isArray(value)) return `[${value.map(serialise).join(',')}]`;
  if (typeof value === 'object' && value !== null) {
    const keys = Object.keys(value).sort();
    return `{${JSON.stringify(keys)}${keys.map((k) => `${serialise((value as Record<string, unknown>)[k])},`).join('')}}`;
  }
  return JSON.stringify(value === undefined ? null : value);
}

/**
 * The checksum Transaction Builder expects in a batch file. Without it, Safe warns that the file
 * "contains some changed properties", which is no way to start installing a security product.
 */
export function builderChecksum(file: { meta: Record<string, unknown> } & Record<string, unknown>): string {
  return keccak256(toHex(serialise({ ...file, meta: { ...file.meta, name: null } })));
}
