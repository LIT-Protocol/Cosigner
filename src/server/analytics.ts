// Server-side product events, for steps no browser sees (a Safe turning enforcement on happens
// on-chain). Same PostHog project and naming as web/lit-analytics.js. Sent only from production.
import { randomUUID } from 'node:crypto';

const TOKEN = 'phc_CC3jC8wKzwQwgPjkt8jajRMXnoGutewKf8zxGQohCX2C';
const HOST = 'https://us.i.posthog.com';
const PRODUCTION_HOST = 'cosigner.litprotocol.com';

/** Best effort: never throws and never delays the caller. `person` is `wallet:0x…`. */
export function track(origin: URL, person: string, event: string, properties: Record<string, string | number | boolean> = {}): void {
  if (origin.hostname !== PRODUCTION_HOST || !/^wallet:0x[0-9a-f]{40}$/.test(person)) return;
  void fetch(`${HOST}/i/v0/e/`, {
    method: 'POST',
    headers: { 'content-type': 'application/json' },
    body: JSON.stringify({
      api_key: TOKEN,
      distinct_id: person,
      uuid: randomUUID(),
      event,
      timestamp: new Date().toISOString(),
      properties: { $lib: 'lit-server', $process_person_profile: true, product: 'cosigner', environment: 'production', source: 'server', schema_version: 1, ...properties },
    }),
    signal: AbortSignal.timeout(10_000),
  }).catch(() => {});
}
