// The service's own view of the chain. Used for display, for deciding what to do next and for
// relaying approvals. The co-signer never relies on any of it.
import { createPublicClient, createWalletClient, encodeFunctionData, http, parseAbi, type PublicClient } from 'viem';
import { privateKeyToAccount } from 'viem/accounts';
import { chain } from '../chains.js';
import { GUARD_SLOT } from '../facts/collect.js';

/** keccak256("fallback_manager.handler.address"), where a Safe keeps its fallback handler. */
const FALLBACK_SLOT = '0x6c9a6c4a39284e37ed1cf53d337577d14212a4870fb976a4366c693b939918d5';
import type { Address, Hex } from '../policy/types.js';

// Existing enrolments are pinned to their guard and frozen action. The first deployment
// predates expiry and generations. Never infer this ABI from a failed RPC call.
export const LEGACY_GUARD = '0xcd693eb5e7d3a6303b3cabbbfe191b26081b5b84';
const legacyAbi = parseAbi([
  'function approved(address safe, bytes32 safeTxHash) view returns (bool)',
  'function approve(address safe, bytes32 safeTxHash, bytes signature)',
]);

export const guardAbi = parseAbi([
  'struct Config { address cosigner; uint32 exitDelay; uint64 disableAt; bytes32 policyHash; }',
  'function config(address safe) view returns (Config)',
  'function generation(address safe) view returns (uint64)',
  'function enforcing(address safe) view returns (bool)',
  'function approvedUntil(address safe, bytes32 safeTxHash) view returns (uint64)',
  'function approve(address safe, bytes32 safeTxHash, uint64 validUntil, bytes signature)',
  'function setup(address cosigner, bytes32 policyHash, uint32 exitDelay)',
  'function setPolicyHash(bytes32 policyHash)',
  'function setCosigner(address cosigner)',
  'function scheduleDisable()',
  'function cancelDisable()',
  'function disable()',
]);
export const safeAbi = parseAbi([
  'function nonce() view returns (uint256)',
  'function getOwners() view returns (address[])',
  'function getThreshold() view returns (uint256)',
  'function setGuard(address guard)',
  'function setFallbackHandler(address handler)',
  'function VERSION() view returns (string)',
  'function getModulesPaginated(address start, uint256 pageSize) view returns (address[] modules, address next)',
]);

export const slotAddr = (word: Hex | undefined): Address =>
  `0x${(word ?? '').replace(/^0x/i, '').toLowerCase().padStart(64, '0').slice(-40)}` as Address;

export interface GuardState {
  /** Address in the Safe's guard slot. */
  installed: Address;
  cosigner: Address;
  policyHash: Hex;
  exitDelay: number;
  disableAt: number;
  generation?: number;
}

export interface SafeState {
  nonce: number;
  owners: Address[];
  threshold: number;
  /** Null where the Safe does not report one. */
  version: string | null;
  modules: Address[];
  /** The Safe's fallback handler, which is what answers for it when it is asked to sign a message. */
  fallbackHandler: Address;
  guard: GuardState | null;
}

export class Onchain {
  private clients = new Map<number, PublicClient>();
  constructor(
    private alchemyKey: string,
    private relayerKey?: Hex,
  ) {}

  private url(chainId: number) {
    return `https://${chain(chainId).alchemyHost}/v2/${this.alchemyKey}`;
  }

  client(chainId: number): PublicClient {
    let c = this.clients.get(chainId);
    if (!c) {
      c = createPublicClient({ transport: http(this.url(chainId), { batch: true }) });
      this.clients.set(chainId, c);
    }
    return c;
  }

  get relayerAddress(): Address | null {
    return this.relayerKey ? privateKeyToAccount(this.relayerKey).address : null;
  }

  async safeState(chainId: number, safe: Address, guard: Address | null): Promise<SafeState> {
    const c = this.client(chainId);
    const [nonce, owners, threshold, slot, cfg, gen, version, modules, handler] = await Promise.all([
      c.readContract({ address: safe, abi: safeAbi, functionName: 'nonce' }),
      c.readContract({ address: safe, abi: safeAbi, functionName: 'getOwners' }),
      c.readContract({ address: safe, abi: safeAbi, functionName: 'getThreshold' }),
      c.getStorageAt({ address: safe, slot: GUARD_SLOT as Hex }),
      guard ? c.readContract({ address: guard, abi: guardAbi, functionName: 'config', args: [safe] }) : null,
      guard && guard.toLowerCase() !== LEGACY_GUARD ? c.readContract({ address: guard, abi: guardAbi, functionName: 'generation', args: [safe] }).catch(() => null) : null,
      c.readContract({ address: safe, abi: safeAbi, functionName: 'VERSION' }).catch(() => null),
      c
        .readContract({ address: safe, abi: safeAbi, functionName: 'getModulesPaginated', args: ['0x0000000000000000000000000000000000000001', 50n] })
        .then((r) => r[0].map((m) => m.toLowerCase() as Address))
        .catch(() => [] as Address[]),
      c.getStorageAt({ address: safe, slot: FALLBACK_SLOT }),
    ]);
    return {
      nonce: Number(nonce),
      owners: owners.map((o) => o.toLowerCase() as Address),
      threshold: Number(threshold),
      version,
      modules,
      fallbackHandler: slotAddr(handler),
      guard: cfg
        ? {
            installed: slotAddr(slot),
            cosigner: cfg.cosigner.toLowerCase() as Address,
            policyHash: cfg.policyHash,
            exitDelay: cfg.exitDelay,
            disableAt: Number(cfg.disableAt),
            ...(gen !== null ? { generation: Number(gen) } : {}),
          }
        : null,
    };
  }

  /** Reads the Safe's current owners directly from chain. */
  async owners(chainId: number, safe: Address): Promise<Address[]> {
    const owners = await this.client(chainId).readContract({ address: safe, abi: safeAbi, functionName: 'getOwners' });
    return owners.map((o) => o.toLowerCase() as Address);
  }

  /** Reads the Safe's nonce at the start of an outflow window (block-based, matching collectFacts). */
  async windowStartNonce(chainId: number, safe: Address, windowHours: number): Promise<number | null> {
    try {
      const c = this.client(chainId);
      const head = await c.getBlockNumber();
      const windowBlocks = BigInt(Math.ceil((windowHours * 3600) / chain(chainId).blockTime));
      // Look 10 blocks further back than collectFacts so slight block progression cannot miss a tx.
      const startBlock = head > windowBlocks + 10n ? head - windowBlocks - 10n : 0n;
      const n = await c.readContract({ address: safe, abi: safeAbi, functionName: 'nonce', blockNumber: startBlock });
      return Number(n);
    } catch {
      return null;
    }
  }

  /** Posts the co-signer's approval to the guard, unless it is already there. Returns the tx hash. */
  async relayApproval(chainId: number, guard: Address, safe: Address, safeTxHash: Hex, validUntil: number | undefined, signature: Hex): Promise<Hex | 'already'> {
    if (!this.relayerKey) throw new Error('no relayer key configured');
    const c = this.client(chainId);
    let data: Hex;
    if (guard.toLowerCase() === LEGACY_GUARD) {
      if (validUntil !== undefined) throw new Error('Unexpected expiring approval for legacy guard');
      if (await c.readContract({ address: guard, abi: legacyAbi, functionName: 'approved', args: [safe, safeTxHash] })) return 'already';
      data = encodeFunctionData({ abi: legacyAbi, functionName: 'approve', args: [safe, safeTxHash, signature] });
    } else {
      if (!validUntil) throw new Error('Missing approval expiry');
      const onchain = await c.readContract({ address: guard, abi: guardAbi, functionName: 'approvedUntil', args: [safe, safeTxHash] });
      if (onchain >= BigInt(validUntil)) return 'already';
      data = encodeFunctionData({ abi: guardAbi, functionName: 'approve', args: [safe, safeTxHash, BigInt(validUntil), signature] });
    }
    const info = chain(chainId);
    const wallet = createWalletClient({
      account: privateKeyToAccount(this.relayerKey),
      transport: http(this.url(chainId)),
      chain: { id: chainId, name: info.name, nativeCurrency: { name: 'Ether', symbol: 'ETH', decimals: 18 }, rpcUrls: { default: { http: [] } } },
    });
    const hash = await wallet.sendTransaction({ to: guard, data });
    const receipt = await c.waitForTransactionReceipt({ hash, timeout: 120_000 });
    if (receipt.status !== 'success') throw new Error(`approval transaction ${hash} reverted`);
    return hash;
  }
}

export function isEnforcing(g: GuardState | null, guard: Address | null, cosigner: Address, now = Date.now() / 1000): boolean {
  if (!g || !guard) return false;
  return (
    g.installed.toLowerCase() === guard.toLowerCase() &&
    g.cosigner === cosigner.toLowerCase() &&
    (g.disableAt === 0 || now < g.disableAt)
  );
}
