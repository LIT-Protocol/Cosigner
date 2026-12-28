import { createAnalytics } from '../lit-analytics.js';

export const analytics = createAnalytics('cosigner');

export interface Me {
  address: string | null;
  admin: boolean;
  chains: { id: number; name: string; guard: string | null }[];
  relayer: string | null;
  runner: string;
}

export async function api(path: string, init: { method?: string; body?: unknown } = {}): Promise<any> {
  const res = await fetch(path, {
    method: init.method ?? 'GET',
    headers: init.body !== undefined ? { 'content-type': 'application/json' } : {},
    body: init.body !== undefined ? JSON.stringify(init.body) : undefined,
    credentials: 'same-origin',
  });
  const json = await res.json().catch(() => ({}));
  if (!res.ok) throw new Error(json.error ?? `request failed (${res.status})`);
  return json;
}

export const short = (a: string) => `${a.slice(0, 6)}…${a.slice(-4)}`;
export const usd = (n: number) => {
  const digits = Math.abs(n) < 100 ? 2 : 0;
  return `$${n.toLocaleString('en-US', { minimumFractionDigits: digits, maximumFractionDigits: digits })}`;
};
export const SAFE_PREFIX: Record<number, string> = { 1: 'eth', 8453: 'base', 42161: 'arb1' };
export const cx = (...parts: (string | false | null | undefined)[]) => parts.filter(Boolean).join(' ');

const ZERO = '0x0000000000000000000000000000000000000000';

export type Mode = 'enforcing' | 'exiting' | 'exited' | 'watching';
export function modeOf(s: any): Mode {
  if (s.enforcing) return s.guardState?.disableAt ? 'exiting' : 'enforcing';
  const g = s.guardState;
  const nowSec = typeof s.blockTimestamp === 'number' ? s.blockTimestamp : Date.now() / 1000;
  if (g?.disableAt && g.cosigner && g.cosigner.toLowerCase() !== ZERO && nowSec >= g.disableAt) return 'exited';
  return 'watching';
}

/** Saves `value` as a JSON file, for Safe's Transaction Builder. */
export function download(name: string, value: unknown) {
  const url = URL.createObjectURL(new Blob([JSON.stringify(value, null, 2)], { type: 'application/json' }));
  const a = document.createElement('a');
  a.href = url;
  a.download = name;
  document.body.append(a);
  a.click();
  a.remove();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
}
