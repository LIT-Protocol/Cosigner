// Redacts RPC credentials, secret env values, and raw transport URLs before errors are returned
// to HTTP clients, persisted to Postgres, or printed to logs — while preserving decoded EVM
// revert error names (e.g. BadSignature, ApprovalExpired) needed for diagnostics and retries.

const SECRET_ENV_KEYS = [
  'ALCHEMY_API_KEY',
  'INFURA_API_KEY',
  'LIT_USAGE_API_KEY',
  'ADMIN_TOKEN',
  'RELAYER_PRIVATE_KEY',
  'SAFE_API_KEY',
  'DATABASE_URL',
] as const;

function extractRevertName(err: unknown): string | null {
  let cur: any = err;
  for (let depth = 0; depth < 6 && cur && typeof cur === 'object'; depth++) {
    if (typeof cur.data?.errorName === 'string' && cur.data.errorName) return cur.data.errorName;
    if (typeof cur.reason === 'string' && cur.reason) return cur.reason;
    cur = cur.cause;
  }
  return null;
}

/** Strips API keys, basic-auth credentials, JSON secrets, and raw RPC URLs from an error message. */
export function sanitizeError(err: unknown, maxLen = 300, extraSecrets: readonly (string | null | undefined)[] = []): string {
  const raw =
    err && typeof err === 'object' && 'shortMessage' in err && typeof (err as any).shortMessage === 'string'
      ? (err as any).shortMessage
      : err instanceof Error
        ? err.message
        : String(err ?? 'unknown error');
  const revertName = extractRevertName(err);

  let cleaned = raw
    // Strip viem multi-line request metadata lines that may carry full RPC URLs or raw payloads.
    .replace(/^\s*(URL|Request body|Details):\s*.*$/gim, '')
    // Redact Alchemy /v2/<key>, Infura /v3/<key>, and similar path-based API keys.
    .replace(/(\/v[23]\/)[^\s/"'?,;)\]}]+/gi, '$1[redacted]')
    // Redact basic-auth URLs (https://user:pass@host).
    .replace(/(https?:\/\/)[^@\s/]+@/gi, '$1[redacted]@')
    // Redact query-string keys/tokens.
    .replace(/([?&](?:api[_-]?key|apikey|key|token|secret)=)[^&\s"'?,;)\]}]+/gi, '$1[redacted]')
    // Redact JSON-shaped credentials/keys (e.g. {"alchemy":"..."}, "x-api-key":"...", "authorization":"Bearer ...").
    .replace(
      /("(?:alchemy|infura|api[_-]?key|apiKey|x-api-key|authorization|token|secret|password|privateKey)"\s*:\s*")[^"]*(")/gi,
      '$1[redacted]$2',
    )
    .replace(/(Bearer\s+)[A-Za-z0-9._~+/=-]{8,}/gi, '$1[redacted]');

  // Redact any known secret values verbatim (env secrets + caller-provided secrets such as --rpc URLs).
  const secrets = new Set<string>();
  for (const k of SECRET_ENV_KEYS) {
    const v = process.env[k];
    if (v && v.length >= 8) secrets.add(v);
  }
  for (const s of extraSecrets) {
    if (s && s.length >= 8) secrets.add(s);
  }
  for (const secret of secrets) {
    if (cleaned.includes(secret)) cleaned = cleaned.split(secret).join('[redacted]');
  }

  cleaned = cleaned.replace(/\s+/g, ' ').trim();
  if (revertName && !cleaned.includes(revertName)) {
    const cleanRevert = revertName.replace(/\s+/g, ' ').trim().slice(0, 80);
    cleaned = cleaned ? `${cleaned} (${cleanRevert})` : cleanRevert;
  }
  if (!cleaned) return 'unexpected error';
  return cleaned.length > maxLen ? `${cleaned.slice(0, maxLen - 1)}…` : cleaned;
}
