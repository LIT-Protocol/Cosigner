import type { IncomingMessage } from 'node:http';

/** At most `max` events per key in any `windowMs`. In memory, which is enough for one instance. */
export class RateLimit {
  private hits = new Map<string, number[]>();
  constructor(
    private max: number,
    private windowMs: number,
  ) {}

  /** Records an event and reports whether it is allowed. */
  take(key: string, now = Date.now()): boolean {
    if (this.hits.size > 20_000) this.hits.clear();
    const recent = (this.hits.get(key) ?? []).filter((t) => now - t < this.windowMs);
    if (recent.length >= this.max) {
      this.hits.set(key, recent);
      return false;
    }
    recent.push(now);
    this.hits.set(key, recent);
    return true;
  }
}

/** The caller's address as the hosting edge reports it. */
export function clientIp(req: IncomingMessage): string {
  // Prefer the rightmost X-Forwarded-For entry appended by the hosting edge proxy before X-Real-IP,
  // since proxies like Railway append to X-Forwarded-For without stripping client-sent X-Real-IP.
  const fwd = req.headers['x-forwarded-for'];
  const last = (Array.isArray(fwd) ? fwd.join(',') : (fwd ?? '')).split(',').map((s) => s.trim()).filter(Boolean).pop();
  if (last) return last.slice(0, 64);
  const real = req.headers['x-real-ip'];
  if (typeof real === 'string' && real.trim()) return real.trim().slice(0, 64);
  return req.socket.remoteAddress ?? 'unknown';
}
