import { createHash } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { keccak256, stringToBytes } from 'viem';
import type { ActionConfig, ActionParams, ActionResult } from './main.js';

const releases = new URL('../../action/', import.meta.url);
const cache = new Map<string, string>();

/** The hash of the release new Safes enrol with. */
export function currentRelease(): string {
  return JSON.parse(readFileSync(new URL('current.json', releases), 'utf8')).sha256;
}

/** The exact bytes of a released action. Refuses a file that does not match its name. */
export function release(sha256: string): string {
  let code = cache.get(sha256);
  if (!code) {
    if (!/^[0-9a-f]{64}$/.test(sha256)) throw new Error('bad release hash');
    code = readFileSync(new URL(`releases/${sha256}.js`, releases), 'utf8');
    if (createHash('sha256').update(code).digest('hex') !== sha256) throw new Error(`release ${sha256} has been altered`);
    cache.set(sha256, code);
  }
  return code;
}

/** The exact code of one Safe's co-signer. Its hash decides its key. */
export function stamp(config: ActionConfig, template: string): string {
  const fixed = {
    chainId: config.chainId,
    safe: config.safe.toLowerCase(),
    guard: config.guard ? config.guard.toLowerCase() : null,
  };
  return `const __COSIGNER_CONFIG__ = ${JSON.stringify(fixed)};\n${template}`;
}

/** Which co-signer to run: a Safe, the guard it was enrolled with, and the action release. */
export interface Target extends ActionConfig {
  /** Release hash. Defaults to the current release. */
  release?: string;
}

export interface Runner {
  kind: 'chipotle' | 'local';
  run(target: Target, params: ActionParams): Promise<ActionResult>;
}

const codeFor = (t: Target, template?: string) => stamp(t, template ?? release(t.release ?? currentRelease()));

/** Runs the action in the enclave, through Chipotle's public API. */
export function chipotleRunner(opts: { baseUrl: string; usageKey: string }): Runner {
  return {
    kind: 'chipotle',
    async run(target, params) {
      const res = await fetch(`${opts.baseUrl.replace(/\/$/, '')}/core/v1/lit_action`, {
        method: 'POST',
        headers: { 'content-type': 'application/json', 'x-api-key': opts.usageKey },
        body: JSON.stringify({ code: codeFor(target), js_params: params }),
        signal: AbortSignal.timeout(60_000),
      });
      const text = await res.text();
      let envelope: any;
      try {
        envelope = JSON.parse(text);
      } catch {
        throw new Error(`lit_action: HTTP ${res.status}: ${text.slice(0, 300)}`);
      }
      if (!res.ok) throw new Error(`lit_action: HTTP ${res.status}: ${text.slice(0, 300)}`);
      if (envelope.has_error) throw new Error(`action failed: ${String(envelope.logs ?? text).slice(0, 500)}`);
      return typeof envelope.response === 'string' ? JSON.parse(envelope.response) : envelope.response;
    },
  };
}

/**
 * Runs the same bundle in this process, with a key derived from the code the way the enclave's is.
 * For development and tests only: the key is not secret, so its signatures protect nothing.
 * `template` overrides the released code, for testing a build that has not been released.
 */
export function localRunner(opts: { fetch?: typeof fetch; template?: string } = {}): Runner {
  return {
    kind: 'local',
    async run(target, params) {
      const code = codeFor(target, opts.template);
      const key = keccak256(stringToBytes(`cosigner-local-dev-key:${code}`));
      const Lit = { Actions: { getLitActionPrivateKey: async () => key } };
      const main = new Function('Lit', 'fetch', `${code}\nreturn main;`)(Lit, opts.fetch ?? fetch);
      return JSON.parse(JSON.stringify(await main(JSON.parse(JSON.stringify(params)))));
    },
  };
}

export function runnerFromEnv(env = process.env): Runner {
  if (env.LIT_USAGE_API_KEY) {
    return chipotleRunner({
      baseUrl: env.LIT_API_BASE_URL ?? 'https://api2.chipotle.litprotocol.com',
      usageKey: env.LIT_USAGE_API_KEY,
    });
  }
  if (env.NODE_ENV === 'production') throw new Error('Production requires LIT_USAGE_API_KEY');
  return localRunner();
}
