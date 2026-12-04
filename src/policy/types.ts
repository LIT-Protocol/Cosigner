export type Address = `0x${string}`;
export type Hex = `0x${string}`;

/** A Safe transaction, exactly the fields that the Safe hashes. */
export interface SafeTx {
  to: Address;
  value: bigint;
  data: Hex;
  operation: 0 | 1;
  safeTxGas: bigint;
  baseGas: bigint;
  gasPrice: bigint;
  gasToken: Address;
  refundReceiver: Address;
  nonce: bigint;
}

/** JSON form of a SafeTx (bigints as decimal strings), used across process boundaries. */
export type SafeTxJson = { [K in keyof SafeTx]: SafeTx[K] extends bigint ? string : SafeTx[K] };

export type Price = { kind: 'fixed'; usd: number } | { kind: 'chainlink'; feed: Address };

export interface PolicyToken {
  address: Address;
  symbol: string;
  decimals: number;
  price: Price;
}

export interface AllowlistEntry {
  address: Address;
  label: string;
  /**
   * recipient: may be paid. contract: may be called, and given token allowances. swap: the same,
   * and value must come back.
   */
  role: 'recipient' | 'contract' | 'swap';
}

/**
 * The rules a team sets for its Safe. Plain JSON with no bigints, so it has one canonical encoding
 * and therefore one hash (see policyHash).
 */
export interface Policy {
  version: 1;
  chainId: number;
  safe: Address;
  native: { symbol: string; price: Price };
  tokens: PolicyToken[];
  allowlist: AllowlistEntry[];
  /** Contracts the Safe may DELEGATECALL, besides the canonical MultiSendCallOnly. */
  delegatecallTargets: Address[];
  rules: {
    /** Payments and calls to addresses the Safe has never dealt with wait this long. */
    newRecipientDelay: { hours: number } | null;
    /** Total value that may leave the Safe within the window. */
    outflowLimit: { usd: number; windowHours: number } | null;
    /** Refuse DELEGATECALL to anything not listed. */
    blockUnknownDelegatecall: boolean;
    /** Above this amount, owners must confirm by passkey. */
    confirmAbove: { usd: number; confirmations: number } | null;
    /** Owner, threshold, module, guard and co-signer changes wait this long. */
    authorityDelay: { hours: number } | null;
    /** Calls to `swap` contracts must return at least this share of the value they take. */
    swapReturns: { minReturnPct: number } | null;
  };
}

/** What a transaction would do, decoded from its call data alone. */
export type Effect =
  | { kind: 'nativeTransfer'; to: Address; amount: bigint }
  | { kind: 'erc20Transfer'; token: Address; to: Address; amount: bigint }
  | { kind: 'erc20Approve'; token: Address; spender: Address; amount: bigint }
  | { kind: 'authority'; action: string; target: Address; exempt?: boolean }
  | { kind: 'delegatecall'; to: Address; selector: Hex }
  /** A batch sent to a MultiSend library that could not be read in full. Always refused. */
  | { kind: 'undecodable'; to: Address }
  | { kind: 'call'; to: Address; selector: Hex; value: bigint };

/** Everything the rules need to know about the world. Gathered separately, so evaluate() is pure. */
export interface Facts {
  /** Timestamp of the block the facts were read at, in seconds. */
  now: number;
  /** The Safe's current on-chain nonce. */
  nonce: bigint;
  /** USD price of one whole unit. Keys are lowercase token addresses, or "native". */
  prices: Record<string, number>;
  /** Lowercase addresses the Safe has paid before, according to chain history. */
  knownRecipients: string[];
  /** USD value that left the Safe inside the outflow window. */
  outflowUsdInWindow: number;
  /** Result of executing the transaction against current state. Null if it could not be run. */
  sim: { ok: boolean; deltas: Record<string, string> } | null;
  /** When the co-signer first saw this transaction (from its own signed receipt). */
  firstSeenAt: number | null;
  /** Number of valid owner passkey confirmations for this transaction. */
  confirmations: number;
}

export type RuleId =
  | 'nonce'
  | 'gasRefund'
  | 'delegatecall'
  | 'authorityDelay'
  | 'newRecipientDelay'
  | 'outflowLimit'
  | 'confirmAbove'
  | 'swapReturns'
  | 'simulation'
  | 'allowlist'
  | 'facts'
  | 'policy';

export interface Reason {
  rule: RuleId;
  level: 'refuse' | 'hold' | 'ok' | 'warn';
  message: string;
}

export interface Verdict {
  decision: 'sign' | 'hold' | 'refuse';
  reasons: Reason[];
  /** For timed holds: the earliest time (seconds) the transaction could pass. */
  holdUntil: number | null;
  /** USD value this transaction moves out of the Safe. */
  outflowUsd: number;
}
