import { readFileSync } from 'node:fs';
import { keccak256, stringToBytes } from 'viem';
import type { ActionConfig, ActionParams, ActionResult } from './main.js';

let template: string | null = null;
export function actionTemplate(): string {
  template ??= readFileSync(new URL('../../dist/action.template.js', import.meta.url), 'utf8');
  return template;
}

/** The exact code of one Safe's co-signer. Its hash decides its key. */
export function stamp(config: ActionConfig, tpl = actionTemplate()): string {
  const fixed = {
    chainId: config.chainId,
    safe: config.safe.toLowerCase(),
    guard: config.guard ? config.guard.toLowerCase() : null,
  };
  return `const __COSIGNER_CONFIG__ = ${JSON.stringify(fixed)};\n${tpl}`;
}

export interface Runner {
  kind: 'chipotle' | 'local';
  run(config: ActionConfig, params: ActionParams): Promise<ActionResult>;
}

/** Runs the action in the enclave, through Chipotle's public API. */
export function chipotleRunner(opts: { baseUrl: string; usageKey: string }): Runner {
  return {
    kind: 'chipotle',
    async run(config, params) {
      const res = await fetch(`${opts.baseUrl.replace(/\/$/, '')}/core/v1/lit_action`, {
        method: 'POST',
        headers: { 'content-type': 'application/json', 'x-api-key': opts.usageKey },
        body: JSON.stringify({ code: stamp(config), js_params: params }),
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
 */
export function localRunner(opts: { fetch?: typeof fetch } = {}): Runner {
  return {
    kind: 'local',
    async run(config, params) {
      const code = stamp(config);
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
  return localRunner();
}
