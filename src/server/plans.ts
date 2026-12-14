// Builds the Safe transactions an owner proposes to turn enforcement on, change the policy or
// leave, in the format Safe{Wallet}'s Transaction Builder imports.
import { encodeFunctionData, getAddress, keccak256, toHex, zeroAddress } from 'viem';
import type { Address, Hex } from '../policy/types.js';
import { signatureState } from './gates.js';
import { LEGACY_GUARD, guardAbi, safeAbi } from './onchain.js';
import type { SafeRow } from './worker.js';

export type PlanKind = 'enable' | 'policy' | 'exit' | 'cancel-exit' | 'remove';

interface Step {
  to: Address;
  data: Hex;
  what: string;
}

export function plan(kind: PlanKind, safe: SafeRow, guard: Address, exitDelayDays = 7) {
  const g = (functionName: any, args: any[] = []) => encodeFunctionData({ abi: guardAbi, functionName, args } as any);
  const setHandler = (handler: Address) =>
    encodeFunctionData({ abi: safeAbi, functionName: 'setFallbackHandler', args: [handler] });
  const signatures = signatureState(guard, safe.info?.fallbackHandler);
  let name: string;
  let steps: Step[];
  switch (kind) {
    case 'enable': {
      if (guard.toLowerCase() === LEGACY_GUARD) throw new Error('Remove the old guard and re-enrol this Safe before enabling enforcement.');
      name = 'Turn on Lit Cosigner';
      const gs = safe.guard_state;
      const now = Date.now() / 1000;
      const exited = !!gs && gs.disableAt > 0 && now >= gs.disableAt;
      const alreadyEnforcing = !!gs && gs.cosigner.toLowerCase() !== zeroAddress && !exited;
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
    case 'cancel-exit':
      name = 'Cancel leaving Lit Cosigner';
      steps = [{ to: guard, data: g('cancelDisable'), what: 'Cancel the exit timer.' }];
      break;
    case 'remove':
      name = 'Remove Lit Cosigner guard';
      steps = [
        {
          to: safe.address,
          data: encodeFunctionData({ abi: safeAbi, functionName: 'setGuard', args: [zeroAddress] }),
          what: 'Remove the guard from the Safe.',
        },
        ...(guard.toLowerCase() !== LEGACY_GUARD && safe.guard_state && safe.guard_state.cosigner.toLowerCase() !== zeroAddress
          ? [{ to: guard, data: g('disable'), what: 'Clear this Safe’s configuration on the guard.' }]
          : []),
        ...(signatures.kind === 'blocked'
          ? [{ to: safe.address, data: setHandler(signatures.restore), what: "Put back Safe's own fallback handler." }]
          : []),
      ];
      break;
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
