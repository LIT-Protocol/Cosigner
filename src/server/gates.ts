// The SignatureGate: the fallback handler that stops a Safe signing messages off-chain while its
// guard is enforcing. One is deployed for each stock Safe handler, at an address that follows from
// the guard's and the handler's, so nothing here needs recording per chain.
import { encodeAbiParameters, getContractAddress, keccak256, stringToHex } from 'viem';
import { SIGNATURE_GATE_BYTECODE } from '../generated/contracts.js';
import type { Address, Hex } from '../policy/types.js';
import { KNOWN_GUARD_ADDRESSES } from './onchain.js';

/** The CREATE2 factory every deployment goes through. */
export const FACTORY = '0x4e59b44847b379578588920ca78fbf26c0b4956c' as Address;
export const GATE_SALT = keccak256(stringToHex('LitSignatureGate.1'));

/**
 * Safe's CompatibilityFallbackHandler 1.3.0 (both deployments) and 1.4.1. A gate runs the stock
 * handler's code as its own, which is only sound for one that keeps no state. So this list is
 * closed, and a Safe with any other handler is told its signatures cannot be blocked.
 */
export const STOCK_HANDLERS: readonly Address[] = [
  '0xf48f2b2d2a534e402487b3ee7c18c33aec0fe5e4',
  '0x017062a1de2fe6b99be3d9d37841fed19f573804',
  '0xfd0732dc9e303f09fcef3a7388ad10a83459ec99',
];

export function gateInitCode(guard: Address, inner: Address): Hex {
  const args = encodeAbiParameters([{ type: 'address' }, { type: 'address' }], [guard, inner]);
  return `0x${SIGNATURE_GATE_BYTECODE.replace(/^0x/, '')}${args.slice(2)}` as Hex;
}

/** Where the gate for a stock handler lives, on every chain. */
export function gateAddress(guard: Address, inner: Address): Address {
  return getContractAddress({ opcode: 'CREATE2', from: FACTORY, salt: GATE_SALT, bytecode: gateInitCode(guard, inner) }).toLowerCase() as Address;
}

export type SignatureState =
  /** The Safe's handler is a gate. `restore` is the stock handler it stands in front of. */
  | { kind: 'blocked'; restore: Address }
  /** A stock handler: the owners can sign for the Safe off-chain. `gate` would stop that. */
  | { kind: 'open'; gate: Address }
  /** No handler at all, so the Safe cannot sign messages anyway. */
  | { kind: 'none' }
  /** A handler this service does not know, and so cannot put a gate in front of. */
  | { kind: 'unknown' };

/** What a Safe's fallback handler means for off-chain signatures under `guard`. */
export function signatureState(guard: Address, handler: string | null | undefined): SignatureState {
  const h = (handler ?? '').toLowerCase();
  if (!h || /^0x0{40}$/.test(h)) return { kind: 'none' };
  for (const inner of STOCK_HANDLERS) {
    if (h === inner) return { kind: 'open', gate: gateAddress(guard, inner) };
    if (h === gateAddress(guard, inner)) return { kind: 'blocked', restore: inner };
  }
  return { kind: 'unknown' };
}

/**
 * Checks whether `handler` is a SignatureGate belonging to `preferredGuard` or any known shipped
 * CosignerGuard deployment (v1–v4), returning the stock handler to restore if so.
 */
export function findBlockedGate(
  handler: string | null | undefined,
  preferredGuard?: Address | null,
): { guard: Address; restore: Address } | null {
  const h = (handler ?? '').toLowerCase();
  if (!h || /^0x0{40}$/.test(h)) return null;
  const candidates: Address[] = [];
  if (preferredGuard) candidates.push(preferredGuard.toLowerCase() as Address);
  for (const g of KNOWN_GUARD_ADDRESSES) {
    if (!candidates.includes(g)) candidates.push(g);
  }
  for (const g of candidates) {
    for (const inner of STOCK_HANDLERS) {
      if (h === gateAddress(g, inner)) return { guard: g, restore: inner };
    }
  }
  return null;
}
