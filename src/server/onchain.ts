// The service's own view of the chain. Used for display, for deciding what to do next and for
// relaying approvals. The co-signer never relies on any of it.
import { createPublicClient, createWalletClient, encodeFunctionData, http, keccak256, parseAbi, type PublicClient } from 'viem';
import { privateKeyToAccount } from 'viem/accounts';
import { chain } from '../chains.js';
import { GUARD_SLOT } from '../facts/collect.js';
import type { Address, Hex } from '../policy/types.js';

/** Storage slot 0 of SafeProxy, where every official Safe stores its singleton (masterCopy). */
export const SINGLETON_SLOT = '0x0000000000000000000000000000000000000000000000000000000000000000' as Hex;
/** keccak256("fallback_manager.handler.address"), where a Safe keeps its fallback handler. */
export const FALLBACK_SLOT = '0x6c9a6c4a39284e37ed1cf53d337577d14212a4870fb976a4366c693b939918d5' as Hex;

/**
 * Official Safe 1.3.0, 1.4.1 and 1.5.0 singletons (canonical & EIP-155, L1 & L2) verified against
 * CosignerGuard, SignatureGate, SimHelper and PreflightHelper across Ethereum, Base and Arbitrum.
 */
export const SUPPORTED_SINGLETONS: Readonly<Record<string, { label: string; versionPrefix: string }>> = {
  '0xd9db270c1b5e3bd161e8c8503c55ceabee709552': { label: 'Safe 1.3.0', versionPrefix: '1.3.' },
  '0x69f4d1788e39c87893c980c06edf4b7f686e2938': { label: 'Safe 1.3.0 (EIP-155)', versionPrefix: '1.3.' },
  '0x3e5c63644e683549055b9be8653de26e0b4cd36e': { label: 'SafeL2 1.3.0', versionPrefix: '1.3.' },
  '0xfb1bffc9d739b8d520daf37df666da4c687191ea': { label: 'SafeL2 1.3.0 (EIP-155)', versionPrefix: '1.3.' },
  '0x41675c099f32341bf84bfc5382af534df5c7461a': { label: 'Safe 1.4.1', versionPrefix: '1.4.' },
  '0x29fcb43b46531bca003ddc8fcb67ffe91900c762': { label: 'SafeL2 1.4.1', versionPrefix: '1.4.' },
  '0xff51a5898e281db6dfc7855790607438df2ca44b': { label: 'Safe 1.5.0', versionPrefix: '1.5.' },
  '0xedd160febbd92e350d4d398fb636302fccd67c7e': { label: 'SafeL2 1.5.0', versionPrefix: '1.5.' },
};

/**
 * Runtime bytecode hashes (`keccak256(code)`) of official SafeProxy deployments (1.0.0 through
 * 1.5.0, including earlier proxies later upgraded to a 1.3.0+ singleton). Rejects EIP-1167 clones
 * and custom proxies whose storage layout or delegatecall semantics are unverified.
 */
export const SUPPORTED_PROXY_CODEHASHES: Readonly<Record<string, string>> = {
  '0xf8fffcb9b9c73fbc4ffb6dc52f0001fa998951e0d4177894b1b899f7732b6eaf': 'SafeProxy 1.0.0',
  '0xd8724d863b8d429d28fc17e2e2f847118c297b4d9c7ec76ef9f8a31328762986': 'SafeProxy 1.1.0',
  '0xaea7d4252f6245f301e540cfbee27d3a88de543af8e49c5c62405d5499fab7e5': 'SafeProxy 1.1.1 / 1.2.0',
  '0xb89c1b3bdf2cf8827818646bce9a8f6e372885f8c55e5c07acbd307cb133b000': 'SafeProxy 1.3.0',
  '0xd7d408ebcd99b2b70be43e20253d6d92a8ea8fab29bd3be7f55b10032331fb4c': 'SafeProxy 1.4.1',
  '0x4e381985ca68b3e5d27b4425fa581c19cf33146d3f887a3cfca96f55528ea46f': 'SafeProxy 1.5.0',
};

/** True for Safe 1.3.x, 1.4.x and 1.5.x (including "+L2" suffixes). */
export function supportedSafeVersion(version: string | null | undefined): boolean {
  if (!version) return false;
  const m = version.match(/^(\d+)\.(\d+)\./);
  if (!m) return false;
  const major = Number(m[1]);
  const minor = Number(m[2]);
  return major === 1 && minor >= 3 && minor <= 5;
}

/** Metadata for every shipped CosignerGuard deployment across Ethereum, Base, and Arbitrum. */
export interface KnownGuard {
  address: Address;
  label: string;
  current: boolean;
  /** True when approve() takes validUntil and exposes approvedUntil(). False only for v1. */
  hasExpiry: boolean;
  /** True when the guard exposes generation(safe) and binds approvals to it. */
  hasGeneration: boolean;
  /** True when the guard exposes disable() to wipe config on removal. */
  hasDisable: boolean;
}

// Existing enrolments are pinned to their guard and frozen action. Never infer ABI from a failed RPC call.
export const LEGACY_GUARD = '0xcd693eb5e7d3a6303b3cabbbfe191b26081b5b84' as Address;
export const KNOWN_GUARDS: Readonly<Record<string, KnownGuard>> = {
  '0xcd693eb5e7d3a6303b3cabbbfe191b26081b5b84': {
    address: '0xcd693eb5e7d3a6303b3cabbbfe191b26081b5b84',
    label: 'CosignerGuard v1 (legacy)',
    current: false,
    hasExpiry: false,
    hasGeneration: false,
    hasDisable: false,
  },
  '0x95f651dfcc1037bfd1f63ff9d0229b88ca8f5167': {
    address: '0x95f651dfcc1037bfd1f63ff9d0229b88ca8f5167',
    label: 'CosignerGuard v2 (legacy)',
    current: false,
    hasExpiry: true,
    hasGeneration: false,
    hasDisable: false,
  },
  '0x72f6b6b2388be86137012d7e51b97294bda87490': {
    address: '0x72f6b6b2388be86137012d7e51b97294bda87490',
    label: 'CosignerGuard v3 (legacy)',
    current: false,
    hasExpiry: true,
    hasGeneration: false,
    hasDisable: false,
  },
  '0x77327b3d2d5e8dc059f103c2f87bba277af563c6': {
    address: '0x77327b3d2d5e8dc059f103c2f87bba277af563c6',
    label: 'CosignerGuard v4 (current)',
    current: true,
    hasExpiry: true,
    hasGeneration: true,
    hasDisable: true,
  },
};

export const KNOWN_GUARD_ADDRESSES: readonly Address[] = Object.values(KNOWN_GUARDS).map((g) => g.address);
export const knownGuard = (addr: string | null | undefined): KnownGuard | null =>
  addr ? (KNOWN_GUARDS[addr.toLowerCase()] ?? null) : null;
export const isKnownGuard = (addr: string | null | undefined): boolean => knownGuard(addr) !== null;
export const isLegacyGuard = (addr: string | null | undefined): boolean => {
  const g = knownGuard(addr);
  return g !== null && !g.current;
};
export const guardHasExpiry = (addr: string | null | undefined): boolean => knownGuard(addr)?.hasExpiry ?? true;
export const guardHasGeneration = (addr: string | null | undefined): boolean => knownGuard(addr)?.hasGeneration ?? true;
export const guardHasDisable = (addr: string | null | undefined): boolean => knownGuard(addr)?.hasDisable ?? true;

/** EIP-7702 delegation designator: 0xef0100 + 20-byte delegate address. Signs normal ECDSA like an EOA. */
export const isEip7702Delegation = (code: string | null | undefined): boolean =>
  typeof code === 'string' && /^0xef0100[0-9a-f]{40}$/i.test(code);
const legacyAbi = parseAbi([
  'function approved(address safe, bytes32 safeTxHash) view returns (bool)',
  'function approve(address safe, bytes32 safeTxHash, bytes signature)',
  'error NotSetUp()',
  'error NotEnforcing()',
  'error BadSignature()',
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
  'function supportsInterface(bytes4 interfaceId) view returns (bool)',
  'function MIN_EXIT_DELAY() view returns (uint32)',
  'function MAX_EXIT_DELAY() view returns (uint32)',
  'error AlreadySetUp()',
  'error NotSetUp()',
  'error NotEnforcing()',
  'error ZeroCosigner()',
  'error ZeroPolicyHash()',
  'error BadExitDelay()',
  'error TimestampOverflow()',
  'error DisableAlreadyScheduled()',
  'error NoDisableScheduled()',
  'error ApprovalExpired()',
  'error BadSignature()',
  'error NotApproved(bytes32 safeTxHash)',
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

export interface GuardConfig {
  cosigner: Address;
  policyHash: Hex;
  exitDelay: number;
  disableAt: number;
}

export interface GuardState {
  /** Address in the Safe's guard slot. */
  installed: Address;
  cosigner: Address;
  policyHash: Hex;
  exitDelay: number;
  disableAt: number;
  generation?: number;
  /** Config read from `installed` when a different known Cosigner guard (e.g. legacy v1–v3) is installed. */
  installedConfig?: GuardConfig | null;
}

export interface SafeState {
  nonce: number;
  owners: Address[];
  /** Owners that have deployed non-EIP-7702 contract bytecode on-chain (e.g. nested Safes, smart wallets). */
  contractOwners: Address[];
  /** Owners whose code could not be read (RPC error or past inspection cap). */
  unknownOwnerCodes?: Address[];
  threshold: number;
  /** Null where the Safe does not report one. */
  version: string | null;
  /** The SafeProxy's singleton (masterCopy) in storage slot 0. */
  singleton: Address;
  /** keccak256 of the Safe contract's deployed runtime bytecode. */
  proxyCodeHash: Hex | null;
  modules: Address[];
  /** The Safe's fallback handler, which is what answers for it when it is asked to sign a message. */
  fallbackHandler: Address;
  /** Authoritative on-chain block timestamp (seconds) from the pinned snapshot block. */
  blockTimestamp: number;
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
    const readAt = async (blockNumber: bigint, blockTimestamp: number): Promise<SafeState> => {
      const [nonce, owners, threshold, slot, singletonWord, proxyCode, cfg, gen, version, modules, handler] = await Promise.all([
        c.readContract({ address: safe, abi: safeAbi, functionName: 'nonce', blockNumber }),
        c.readContract({ address: safe, abi: safeAbi, functionName: 'getOwners', blockNumber }),
        c.readContract({ address: safe, abi: safeAbi, functionName: 'getThreshold', blockNumber }),
        c.getStorageAt({ address: safe, slot: GUARD_SLOT as Hex, blockNumber }),
        c.getStorageAt({ address: safe, slot: SINGLETON_SLOT, blockNumber }),
        c.getCode({ address: safe, blockNumber }),
        guard ? c.readContract({ address: guard, abi: guardAbi, functionName: 'config', args: [safe], blockNumber }) : null,
        guard && guardHasGeneration(guard)
          ? c.readContract({ address: guard, abi: guardAbi, functionName: 'generation', args: [safe], blockNumber }).catch(() => null)
          : null,
        c.readContract({ address: safe, abi: safeAbi, functionName: 'VERSION', blockNumber }).catch(() => null),
        c
          .readContract({
            address: safe,
            abi: safeAbi,
            functionName: 'getModulesPaginated',
            args: ['0x0000000000000000000000000000000000000001', 50n],
            blockNumber,
          })
          .then((r) => r[0].map((m) => m.toLowerCase() as Address))
          .catch(() => [] as Address[]),
        c.getStorageAt({ address: safe, slot: FALLBACK_SLOT, blockNumber }),
      ]);

      const installed = slotAddr(slot);
      let installedConfig: GuardConfig | null = null;
      if (isKnownGuard(installed) && (!guard || installed !== guard.toLowerCase())) {
        const icfg = await c
          .readContract({ address: installed, abi: guardAbi, functionName: 'config', args: [safe], blockNumber })
          .catch(() => null);
        if (icfg) {
          installedConfig = {
            cosigner: icfg.cosigner.toLowerCase() as Address,
            policyHash: icfg.policyHash,
            exitDelay: icfg.exitDelay,
            disableAt: Number(icfg.disableAt),
          };
        }
      }

      const normOwners = owners.map((o) => o.toLowerCase() as Address);
      const inspectCap = 30;
      const inspected = normOwners.slice(0, inspectCap);
      const ownerCodes = await Promise.all(
        inspected.map((o) =>
          c
            .getCode({ address: o, blockNumber })
            .then((code) => ({ ok: true as const, code: code ?? '0x' }))
            .catch(() => ({ ok: false as const, code: '' })),
        ),
      );
      const contractOwners: Address[] = [];
      const unknownOwnerCodes: Address[] = [...normOwners.slice(inspectCap)];
      for (let i = 0; i < inspected.length; i++) {
        const r = ownerCodes[i]!;
        if (!r.ok) {
          unknownOwnerCodes.push(inspected[i]!);
        } else if (r.code && r.code !== '0x' && !isEip7702Delegation(r.code)) {
          contractOwners.push(inspected[i]!);
        }
      }

      return {
        nonce: Number(nonce),
        owners: normOwners,
        contractOwners,
        unknownOwnerCodes,
        threshold: Number(threshold),
        version,
        singleton: slotAddr(singletonWord),
        proxyCodeHash: proxyCode && proxyCode !== '0x' ? keccak256(proxyCode) : null,
        modules,
        fallbackHandler: slotAddr(handler),
        blockTimestamp,
        guard: cfg
          ? {
              installed,
              cosigner: cfg.cosigner.toLowerCase() as Address,
              policyHash: cfg.policyHash,
              exitDelay: cfg.exitDelay,
              disableAt: Number(cfg.disableAt),
              ...(gen !== null ? { generation: Number(gen) } : {}),
              ...(installedConfig ? { installedConfig } : {}),
            }
          : null,
      };
    };

    // Pin all reads to one latest block so nonce, guard config, storage slots and timestamp form a
    // single consistent snapshot. If a load-balanced RPC node lags by 1 block, retry once at head - 1.
    const latest = await c.getBlock({ blockTag: 'latest' });
    try {
      return await readAt(latest.number, Number(latest.timestamp));
    } catch (firstErr) {
      if (latest.number <= 0n) throw firstErr;
      const prev = await c.getBlock({ blockNumber: latest.number - 1n }).catch(() => null);
      if (!prev) throw firstErr;
      return await readAt(prev.number, Number(prev.timestamp));
    }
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

  /**
   * Returns whether `safeTxHash` currently holds an approval on-chain valid at least until `minValidUntilSec`.
   * Pass the new approval's `validUntil` when checking whether a renewal is already on-chain, or `nowSec`
   * when checking whether a previously relayed approval is still live.
   */
  async isApprovedOnchain(
    chainId: number,
    guard: Address,
    safe: Address,
    safeTxHash: Hex,
    minValidUntilSec: number,
  ): Promise<boolean> {
    const c = this.client(chainId);
    if (!guardHasExpiry(guard)) {
      return Boolean(await c.readContract({ address: guard, abi: legacyAbi, functionName: 'approved', args: [safe, safeTxHash] }));
    }
    const until = await c.readContract({ address: guard, abi: guardAbi, functionName: 'approvedUntil', args: [safe, safeTxHash] });
    return until > 0n && until >= BigInt(minValidUntilSec);
  }

  /** Relayer native balance in wei, or null if no relayer is configured. */
  async relayerBalance(chainId: number): Promise<bigint | null> {
    const addr = this.relayerAddress;
    if (!addr) return null;
    return this.client(chainId).getBalance({ address: addr });
  }

  /** Posts the co-signer's approval to the guard, unless it is already there. Returns the tx hash. */
  async relayApproval(
    chainId: number,
    guard: Address,
    safe: Address,
    safeTxHash: Hex,
    validUntil: number | undefined,
    signature: Hex,
  ): Promise<Hex | 'already'> {
    if (!this.relayerKey) throw new Error('no relayer key configured');
    const c = this.client(chainId);
    const account = privateKeyToAccount(this.relayerKey);
    let data: Hex;
    if (!guardHasExpiry(guard)) {
      if (validUntil !== undefined) throw new Error('Unexpected expiring approval for legacy guard');
      if (await c.readContract({ address: guard, abi: legacyAbi, functionName: 'approved', args: [safe, safeTxHash] })) return 'already';
      // Simulate with full error ABI so custom reverts decode cleanly before spending gas.
      await c.simulateContract({ account, address: guard, abi: legacyAbi, functionName: 'approve', args: [safe, safeTxHash, signature] });
      data = encodeFunctionData({ abi: legacyAbi, functionName: 'approve', args: [safe, safeTxHash, signature] });
    } else {
      if (!validUntil) throw new Error('Missing approval expiry');
      const onchain = await c.readContract({ address: guard, abi: guardAbi, functionName: 'approvedUntil', args: [safe, safeTxHash] });
      if (onchain >= BigInt(validUntil)) return 'already';
      // Simulate with full error ABI so BadSignature / ApprovalExpired / NotEnforcing decode by name.
      await c.simulateContract({
        account,
        address: guard,
        abi: guardAbi,
        functionName: 'approve',
        args: [safe, safeTxHash, BigInt(validUntil), signature],
      });
      data = encodeFunctionData({ abi: guardAbi, functionName: 'approve', args: [safe, safeTxHash, BigInt(validUntil), signature] });
    }
    const info = chain(chainId);
    const wallet = createWalletClient({
      account,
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
